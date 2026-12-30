"""
test_cli_and_mcp.py - Behavioral tests for CLI stdout/stderr contracts, lazy import
side-effect freedom, MCP JSON-RPC 2.0 server (`oob_ha_api` lease + `oob_ha_api_call` +
`oob_revoke`), and `MinimalWebSocket` / atomic secret rotation in `rotate_ha_service_token.py`.
"""

from __future__ import annotations

import base64
import hashlib
import importlib
import importlib.util
import io
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from ha_oob_gate import __version__
from ha_oob_gate.mcp_server import handle_mcp_jsonrpc_message
from ha_oob_gate.rotate_ha_service_token import MinimalWebSocket, write_secret_file_atomic


class TestCliMcpAndTokenRotation(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.runtime_dir = os.path.join(self.tmp_dir.name, "runtime")
        os.makedirs(self.runtime_dir, mode=0o700, exist_ok=True)
        self.config = {
            "ha_url": "https://homeassistant.example.com",
            "ha_trusted_ip": "192.0.2.10",
            "webhook_id": "e" * 32,
            "callback_host": "192.0.2.20",
            "callback_port": 8443,
            "listen_port": 8443,
            "timeout_seconds": 30,
            "socket_path": os.path.join(self.tmp_dir.name, "daemon.sock"),
        }
        # Create dummy socket file so `os.path.exists(config["socket_path"])` is True for local CLI path
        open(self.config["socket_path"], "w", encoding="utf-8").close()

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_importing_cli_has_zero_filesystem_mutation_side_effects(self) -> None:
        import ha_oob_gate.cli as cli_mod

        with patch("os.makedirs", side_effect=AssertionError("Import must not call os.makedirs!")):
            with patch("os.chmod", side_effect=AssertionError("Import must not call os.chmod!")):
                importlib.reload(cli_mod)

    def test_cli_subcommands_emit_machine_clean_stdout_and_banners_on_stderr(self) -> None:
        import ha_oob_gate.cli as cli_mod

        with patch.dict(os.environ, {"XDG_RUNTIME_DIR": self.runtime_dir}, clear=False):
            with patch("ha_oob_gate.cli.load_config", return_value=self.config):
                # 1. `oob-auth k8s-token` -> stdout is `export K8S_JIT_TOKEN=...`, banners on stderr
                out_k8s, err_k8s = io.StringIO(), io.StringIO()
                with patch(
                    "ha_oob_gate.cli.send_unix_socket_request",
                    return_value={
                        "status": "approved",
                        "request_id": "req-k8s-1",
                        "caller_nonce": "nonce-k8s-1",
                        "token": "eyJhbGciOiJSUzI1NiJ9.fake.k8sjwt",
                        "service_account": "jit-system/jit-oob-123",
                        "expires_at": "2026-11-11T20:00:00Z",
                    },
                ):
                    with redirect_stdout(out_k8s), redirect_stderr(err_k8s):
                        cli_mod.main(["k8s-token", "--namespaces", "default", "--reason", "Deploy app"])
                self.assertEqual(out_k8s.getvalue(), "export K8S_JIT_TOKEN=eyJhbGciOiJSUzI1NiJ9.fake.k8sjwt\n")
                self.assertIn("[oob-auth]", err_k8s.getvalue())

                # 2. `oob-auth secret-checkout` (without `--stdout`) -> stdout is ONLY the 0600 file path!
                out_sec, err_sec = io.StringIO(), io.StringIO()
                with patch(
                    "ha_oob_gate.cli.send_unix_socket_request",
                    return_value={"status": "approved", "value": "top-secret-api-token"},
                ):
                    with redirect_stdout(out_sec), redirect_stderr(err_sec):
                        with self.assertRaises(SystemExit) as cm_sec:
                            cli_mod.main(["secret-checkout", "--key", "ext_api", "--reason", "Backup"])
                        self.assertEqual(cm_sec.exception.code, 0)
                sec_path = out_sec.getvalue().strip()
                self.assertTrue(os.path.isfile(sec_path), f"Expected file path on stdout, got: {sec_path!r}")
                self.assertEqual(os.stat(sec_path).st_mode & 0o777, 0o600)
                with open(sec_path, "r", encoding="utf-8") as sf:
                    self.assertEqual(sf.read(), "top-secret-api-token")
                self.assertIn("[oob-auth]", err_sec.getvalue())

                # 3. `oob-auth confirm` -> stdout emits `receipt_hmac` returned by GenericConfirmModule.grant()
                expected_hmac = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
                out_conf, err_conf = io.StringIO(), io.StringIO()
                with patch(
                    "ha_oob_gate.cli.send_unix_socket_request",
                    return_value={"status": "approved", "approved_at": 1700000000, "receipt_hmac": expected_hmac},
                ):
                    with redirect_stdout(out_conf), redirect_stderr(err_conf):
                        with self.assertRaises(SystemExit) as cm_conf:
                            cli_mod.main(["confirm", "--summary", "Rotate TLS cert", "--reason", "Scheduled maintenance"])
                        self.assertEqual(cm_conf.exception.code, 0)
                self.assertEqual(out_conf.getvalue(), f"{expected_hmac}\n")
                self.assertIn(expected_hmac, err_conf.getvalue())

    def test_mcp_server_version_and_ha_api_lease_workflow(self) -> None:
        init_resp = handle_mcp_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, self.config)
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "ha-oob-gate")
        self.assertEqual(init_resp["result"]["serverInfo"]["version"], __version__)
        self.assertEqual(__version__, "5.7.3")

        list_resp = handle_mcp_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, self.config)
        tool_names = {t["name"] for t in list_resp["result"]["tools"]}
        self.assertEqual(
            tool_names,
            {
                "oob_sudo_batch",
                "oob_k8s_token",
                "oob_github_token",
                "oob_github_create_repo",
                "oob_github_set_tier",
                "oob_ha_api",
                "oob_ha_api_call",
                "oob_secret_checkout",
                "oob_confirm",
                "oob_self_update",
                "oob_revoke",
            },
        )

        # 1. `oob_ha_api` in `mode="single"` without `path` returns validation error
        err_single = handle_mcp_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "oob_ha_api", "arguments": {"mode": "single", "reason": "Missing path"}},
            },
            self.config,
            socket_requester=lambda s, p, t: {"status": "approved"},
        )
        self.assertTrue(err_single["result"]["isError"])

        # 2. `oob_ha_api` in `mode="lease"` WITHOUT `path` succeeds, followed by `oob_ha_api_call` and `oob_revoke`
        recorded_ipc = []

        def fake_ipc(sock_path, payload, timeout):
            recorded_ipc.append(payload)
            if payload["action"] == "module_request" and payload["module"] == "ha_api":
                return {"status": "approved", "request_id": "lease-123", "caller_nonce": "cnonce-456", "mode": "lease"}
            if payload["action"] == "ha_proxy_call":
                return {"status": "ok", "http_status": 200, "data": [{"entity_id": "sensor.temp", "state": "21.5"}]}
            if payload["action"] == "revoke":
                return {"status": "revoked", "request_id": payload["request_id"]}
            return {"status": "error"}

        lease_resp = handle_mcp_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "oob_ha_api", "arguments": {"mode": "lease", "scope": "read", "reason": "Read sensors"}},
            },
            self.config,
            socket_requester=fake_ipc,
        )
        self.assertFalse(lease_resp["result"]["isError"])

        call_resp = handle_mcp_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "oob_ha_api_call",
                    "arguments": {
                        "request_id": "lease-123",
                        "caller_nonce": "cnonce-456",
                        "method": "GET",
                        "path": "/api/states",
                    },
                },
            },
            self.config,
            socket_requester=fake_ipc,
        )
        self.assertFalse(call_resp["result"]["isError"])
        self.assertIn("sensor.temp", call_resp["result"]["content"][0]["text"])

        rev_resp = handle_mcp_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "oob_revoke",
                    "arguments": {"request_id": "lease-123", "caller_nonce": "cnonce-456"},
                },
            },
            self.config,
            socket_requester=fake_ipc,
        )
        self.assertFalse(rev_resp["result"]["isError"])
        self.assertEqual([p["action"] for p in recorded_ipc], ["module_request", "ha_proxy_call", "revoke"])

    def test_rotate_ha_service_token_atomic_0600_write_and_websocket_framing(self) -> None:
        # 1. Atomic 0600 secret file write (never world-readable at creation)
        tok_path = Path(self.tmp_dir.name) / "secrets" / "ha_admin_token"
        write_secret_file_atomic(tok_path, "new-long-lived-token-xyz")
        self.assertEqual(tok_path.read_text(encoding="utf-8"), "new-long-lived-token-xyz\n")
        self.assertEqual(tok_path.stat().st_mode & 0o777, 0o600)

        # 2. MinimalWebSocket buffered HTTP upgrade (coalesced with first WS frame + ping/pong!)
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        server_seen_pong = threading.Event()

        def make_server_frame(opcode: int, payload: bytes) -> bytes:
            hdr = bytearray([0x80 | opcode])
            n = len(payload)
            if n < 126:
                hdr.append(n)
            elif n < 65536:
                hdr.append(126)
                hdr.extend(struct.pack("!H", n))
            else:
                hdr.append(127)
                hdr.extend(struct.pack("!Q", n))
            return bytes(hdr) + payload

        def read_masked_client_frame(conn: socket.socket) -> tuple[int, bytes]:
            b1, b2 = conn.recv(2)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                (length,) = struct.unpack("!H", conn.recv(2))
            elif length == 127:
                (length,) = struct.unpack("!Q", conn.recv(8))
            mask_key = conn.recv(4) if masked else b""
            data = bytearray()
            while len(data) < length:
                data.extend(conn.recv(length - len(data)))
            if masked:
                return opcode, bytes(b ^ mask_key[i % 4] for i, b in enumerate(data))
            return opcode, bytes(data)

        def ws_server():
            conn, _ = srv.accept()
            try:
                req = b""
                while b"\r\n\r\n" not in req:
                    req += conn.recv(4096)
                ws_key = ""
                for line in req.decode("latin1").split("\r\n"):
                    if line.lower().startswith("sec-websocket-key:"):
                        ws_key = line.split(":", 1)[1].strip()
                accept = base64.b64encode(
                    hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
                ).decode("ascii")

                # Coalesce 101 Switching Protocols + Ping frame + auth_required JSON frame in ONE sendall()!
                greeting = make_server_frame(0x1, json.dumps({"type": "auth_required"}).encode("utf-8"))
                ping_frame = make_server_frame(0x9, b"ping-check")
                conn.sendall(
                    (
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    ).encode("ascii")
                    + ping_frame
                    + greeting
                )

                # Expect masked Pong (`0xA`), then masked auth JSON (`0x1`)
                op1, data1 = read_masked_client_frame(conn)
                if op1 == 0xA and data1 == b"ping-check":
                    server_seen_pong.set()
                op2, data2 = read_masked_client_frame(conn)
                auth_msg = json.loads(data2.decode("utf-8"))
                if op2 == 0x1 and auth_msg.get("access_token") == "test-tok":
                    conn.sendall(make_server_frame(0x1, json.dumps({"type": "auth_ok"}).encode("utf-8")))
            finally:
                conn.close()
                srv.close()

        t = threading.Thread(target=ws_server, daemon=True)
        t.start()
        with MinimalWebSocket(f"ws://127.0.0.1:{port}/api/websocket", verify_ssl=False, timeout=5.0) as ws:
            ws.authenticate("test-tok")
        self.assertTrue(server_seen_pong.wait(timeout=2.0))

    def test_github_app_setup_and_legacy_agy_topics(self):
        from ha_oob_gate.modules.github_token import evaluate_repo_tag_policy
        from ha_oob_gate.setup_github_app import (
            render_manifest_html,
            update_github_app_config,
            write_private_key_atomic,
        )

        # Verify both oob-* and legacy agy-* topics are honored
        self.assertEqual(evaluate_repo_tag_policy(["agy-oob"], {}, "write")[0], "oob")
        self.assertEqual(evaluate_repo_tag_policy(["oob-oob"], {}, "write")[0], "oob")
        self.assertEqual(evaluate_repo_tag_policy(["agy-oob"], {}, "read")[0], "auto")
        self.assertEqual(evaluate_repo_tag_policy(["agy-write"], {}, "write")[0], "auto")
        self.assertEqual(evaluate_repo_tag_policy(["agy-deny", "oob-write"], {}, "write")[0], "deny")

        # Verify atomic 0400 PEM write and config update with empty installation_id for multi-owner discovery
        pem_path = Path(self.tmp_dir.name) / "secrets" / "github_app.pem"
        cfg_path = Path(self.tmp_dir.name) / "config.json"
        write_private_key_atomic(pem_path, "-----BEGIN RSA PRIVATE KEY-----\nMIIB...\n-----END RSA PRIVATE KEY-----")
        self.assertEqual(pem_path.stat().st_mode & 0o777, 0o400)

        cfg = update_github_app_config(cfg_path, app_id="123456", private_key_path=pem_path, default_repo_policy="oob")
        self.assertEqual(cfg["module_config"]["github_token"]["app_id"], "123456")
        self.assertEqual(cfg["module_config"]["github_token"]["installation_id"], "")
        self.assertEqual(cfg["module_config"]["github_token"]["default_repo_policy"], "oob")
        manifest_html = render_manifest_html()
        self.assertIn("https://github.com/settings/apps/new", manifest_html)
        self.assertNotIn("lock" + "lab", manifest_html.lower())

    def test_github_workflows_cli_mcp_manifest_and_blueprint_group_fix(self) -> None:
        import ha_oob_gate.cli as cli_mod
        from ha_oob_gate.setup_github_app import build_app_manifest

        # 1. Manifest uses generic names and grants workflows: write + actions/checks: read to token-broker, never to repo-creator
        broker_manifest = build_app_manifest(role="token-broker")
        creator_manifest = build_app_manifest(role="repo-creator")
        custom_creator_manifest = build_app_manifest(app_name="custom-gate", role="repo-creator")
        self.assertEqual(broker_manifest["name"], "ha-oob-gate")
        self.assertEqual(creator_manifest["name"], "ha-oob-repo-creator")
        self.assertEqual(custom_creator_manifest["name"], "custom-gate")
        broker_perms = broker_manifest["default_permissions"]
        creator_perms = creator_manifest["default_permissions"]
        self.assertEqual(broker_perms.get("workflows"), "write")
        self.assertEqual(broker_perms.get("actions"), "read")
        self.assertEqual(broker_perms.get("checks"), "read")
        self.assertNotIn("workflows", creator_perms)
        self.assertNotIn("actions", creator_perms)
        self.assertNotIn("checks", creator_perms)

        # 2. CLI `--workflows` passes `workflows=True` in params and prints clean stdout
        seen_payloads = []

        def fake_sock(sock_path, payload, timeout):
            seen_payloads.append(payload)
            return {
                "status": "approved",
                "request_id": "req-gh-wf-1",
                "caller_nonce": "cnonce-gh-wf-1",
                "token": "ghs_workflows_tok",
            }

        with patch.dict(os.environ, {"XDG_RUNTIME_DIR": self.runtime_dir}, clear=False):
            with patch("ha_oob_gate.cli.load_config", return_value=self.config):
                out_gh, err_gh = io.StringIO(), io.StringIO()
                with patch("ha_oob_gate.cli.send_unix_socket_request", side_effect=fake_sock):
                    with redirect_stdout(out_gh), redirect_stderr(err_gh):
                        with self.assertRaises(SystemExit) as cm:
                            cli_mod.main([
                                "github-token",
                                "--repo",
                                "example-owner/sample-app",
                                "--permission",
                                "write",
                                "--workflows",
                                "--reason",
                                "Add CI workflow",
                            ])
                        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(out_gh.getvalue(), "ghs_workflows_tok\n")
        self.assertIn("WRITE+WORKFLOWS", err_gh.getvalue())
        self.assertTrue(seen_payloads[-1]["params"]["workflows"])

        # 3. MCP `oob_github_token` forwards `workflows=True`
        mcp_calls = []
        mcp_resp = handle_mcp_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "oob_github_token",
                    "arguments": {
                        "repo": "example-owner/sample-app",
                        "permission": "write",
                        "workflows": True,
                        "reason": "Add CI workflow",
                    },
                },
            },
            self.config,
            socket_requester=lambda s, p, t: (mcp_calls.append(p) or {"status": "approved", "token": "ghs_mcp_wf"}),
        )
        self.assertFalse(mcp_resp["result"]["isError"])
        self.assertTrue(mcp_calls[-1]["params"]["workflows"])

        # 4. Blueprint omits `group:` on mobile notifications and clears `live_update: false` on Deny/Timeout
        bp_text = (Path(REPO_ROOT) / "homeassistant" / "universal_oob_auth_blueprint.yaml").read_text(encoding="utf-8")
        actions_section = bp_text.split("\nactions:\n", 1)[1]
        self.assertNotIn("group:", actions_section)
        self.assertEqual(actions_section.count("live_update: false"), 2)

        if importlib.util.find_spec("yaml") is not None:
            import yaml

            class _HaSafeLoader(yaml.SafeLoader):
                pass

            for tag in ("!input", "!secret"):
                _HaSafeLoader.add_constructor(tag, lambda loader, node: f"{node.tag}:{node.value}")

            bp = yaml.load(bp_text, Loader=_HaSafeLoader)

            def walk(obj):
                if isinstance(obj, dict):
                    if obj.get("action") == "{{ notify_action }}":
                        nested = (obj.get("data") or {}).get("data") or {}
                        self.assertNotIn("group", nested)
                    for v in obj.values():
                        walk(v)
                elif isinstance(obj, list):
                    for item in obj:
                        walk(item)

            walk(bp["actions"])

    def test_k8s_token_allow_pvc_cli_and_mcp_forwarding(self) -> None:
        import ha_oob_gate.cli as cli_mod

        seen_cli = []

        def fake_sock(sock_path, payload, timeout):
            seen_cli.append(payload)
            return {
                "status": "approved",
                "request_id": "req-k8s-pvc-1",
                "caller_nonce": "cnonce-k8s-pvc-1",
                "token": "eyJhbGciOiJSUzI1NiJ9.pvc.jwt",
                "service_account": "jit-system:jit-oob-123--pvc--pvc-a--pvc--pvc-b--end",
                "allowed_pvcs": ["pvc-a", "pvc-b"],
                "expires_at": "2026-11-20T20:00:00Z",
            }

        with patch.dict(os.environ, {"XDG_RUNTIME_DIR": self.runtime_dir}, clear=False):
            with patch("ha_oob_gate.cli.load_config", return_value=self.config):
                out_k8s, err_k8s = io.StringIO(), io.StringIO()
                with patch("ha_oob_gate.cli.send_unix_socket_request", side_effect=fake_sock):
                    with redirect_stdout(out_k8s), redirect_stderr(err_k8s):
                        cli_mod.main([
                            "k8s-token",
                            "--role",
                            "jit-workload-operator",
                            "--namespaces",
                            "app-workloads",
                            "--allow-pvc",
                            "pvc-a",
                            "--allow-pvc",
                            "pvc-b",
                            "--reason",
                            "Deploy with PVCs",
                        ])
        self.assertEqual(out_k8s.getvalue(), "export K8S_JIT_TOKEN=eyJhbGciOiJSUzI1NiJ9.pvc.jwt\n")
        self.assertEqual(seen_cli[-1]["params"]["allow_pvcs"], ["pvc-a", "pvc-b"])
        self.assertIn("AllowedPVCs: pvc-a, pvc-b", err_k8s.getvalue())

        seen_mcp = []
        mcp_resp = handle_mcp_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "oob_k8s_token",
                    "arguments": {
                        "role": "jit-workload-operator",
                        "namespaces": ["app-workloads"],
                        "allow_pvcs": ["pvc-app-data"],
                        "reason": "Deploy sample-app",
                    },
                },
            },
            self.config,
            socket_requester=lambda s, p, t: (seen_mcp.append(p) or {"status": "approved", "token": "jwt-mcp"}),
        )
        self.assertFalse(mcp_resp["result"]["isError"])
        self.assertEqual(seen_mcp[-1]["params"]["allow_pvcs"], ["pvc-app-data"])

    def test_github_set_tier_cli_and_mcp_forwarding(self) -> None:
        import ha_oob_gate.cli as cli_mod

        seen_cli = []

        def fake_sock(sock_path, payload, timeout):
            seen_cli.append(payload)
            return {
                "status": "approved",
                "repo": "example-org/workload-gitops",
                "oob_tier": "write",
                "topic": "oob-write",
                "previous_oob_topics": ["oob-oob"],
                "topics": ["oob-write", "gitops"],
            }

        with patch.dict(os.environ, {"XDG_RUNTIME_DIR": self.runtime_dir}, clear=False):
            with patch("ha_oob_gate.cli.load_config", return_value=self.config):
                out_gh, err_gh = io.StringIO(), io.StringIO()
                with patch("ha_oob_gate.cli.send_unix_socket_request", side_effect=fake_sock):
                    with redirect_stdout(out_gh), redirect_stderr(err_gh):
                        with self.assertRaises(SystemExit) as cm:
                            cli_mod.main([
                                "github-set-tier",
                                "--repo",
                                "example-org/workload-gitops",
                                "--oob-tier",
                                "write",
                                "--reason",
                                "Promote workload GitOps repo",
                            ])
                        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(out_gh.getvalue(), "oob-write\n")
        self.assertEqual(seen_cli[-1]["module"], "github_repo_tier")
        self.assertEqual(seen_cli[-1]["params"]["oob_tier"], "write")
        self.assertIn("oob-oob -> oob-write", err_gh.getvalue())

        seen_mcp = []
        mcp_resp = handle_mcp_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "oob_github_set_tier",
                    "arguments": {
                        "repo": "example-org/workload-gitops",
                        "oob_tier": "write",
                        "reason": "Promote repo via MCP",
                    },
                },
            },
            self.config,
            socket_requester=lambda s, p, t: (
                seen_mcp.append(p)
                or {"status": "approved", "repo": "example-org/workload-gitops", "topic": "oob-write"}
            ),
        )
        self.assertFalse(mcp_resp["result"]["isError"])
        self.assertEqual(seen_mcp[-1]["module"], "github_repo_tier")
        self.assertEqual(seen_mcp[-1]["params"]["oob_tier"], "write")

        # Verify `github-repo-tier` + `--tier` CLI alias and `oob_github_repo_tier` MCP alias
        seen_alias_cli = []
        with patch.dict(os.environ, {"XDG_RUNTIME_DIR": self.runtime_dir}, clear=False):
            with patch("ha_oob_gate.cli.load_config", return_value=self.config):
                out_al, err_al = io.StringIO(), io.StringIO()
                with patch(
                    "ha_oob_gate.cli.send_unix_socket_request",
                    side_effect=lambda sp, payload, timeout=0: (
                        seen_alias_cli.append(payload)
                        or {
                            "status": "approved",
                            "repo": "example-owner/static-site",
                            "oob_tier": "write",
                            "topic": "oob-write",
                            "previous_oob_topics": ["oob-oob"],
                            "topics": ["oob-write"],
                        }
                    ),
                ):
                    with redirect_stdout(out_al), redirect_stderr(err_al):
                        with self.assertRaises(SystemExit) as cm_al:
                            cli_mod.main([
                                "github-repo-tier",
                                "--repo",
                                "example-owner/static-site",
                                "--tier",
                                "write",
                                "--reason",
                                "Alias test",
                            ])
                        self.assertEqual(cm_al.exception.code, 0)
        self.assertEqual(out_al.getvalue(), "oob-write\n")
        self.assertEqual(seen_alias_cli[-1]["module"], "github_repo_tier")
        self.assertEqual(seen_alias_cli[-1]["params"]["oob_tier"], "write")

        seen_alias_mcp = []
        mcp_al_resp = handle_mcp_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "oob_github_repo_tier",
                    "arguments": {
                        "repo": "example-owner/static-site",
                        "tier": "write",
                        "reason": "MCP alias test",
                    },
                },
            },
            self.config,
            socket_requester=lambda s, p, t: (
                seen_alias_mcp.append(p)
                or {"status": "approved", "repo": "example-owner/static-site", "topic": "oob-write"}
            ),
        )
        self.assertFalse(mcp_al_resp["result"]["isError"])
        self.assertEqual(seen_alias_mcp[-1]["module"], "github_repo_tier")
        self.assertEqual(seen_alias_mcp[-1]["params"]["oob_tier"], "write")

    def test_k8s_token_jit_fleet_reconciler_cli_and_mcp_defaults(self) -> None:
        import ha_oob_gate.cli as cli_mod

        seen_cli = []

        def fake_sock(sock_path, payload, timeout):
            seen_cli.append(payload)
            return {
                "status": "approved",
                "request_id": "req-k8s-fleet-1",
                "caller_nonce": "cnonce-k8s-fleet-1",
                "token": "eyJhbGciOiJSUzI1NiJ9.fleet.jwt",
                "service_account": "jit-system:jit-oob-fleet1",
                "expires_at": "2026-12-06T19:00:00Z",
            }

        with patch.dict(os.environ, {"XDG_RUNTIME_DIR": self.runtime_dir}, clear=False):
            with patch("ha_oob_gate.cli.load_config", return_value=self.config):
                out_cli, err_cli = io.StringIO(), io.StringIO()
                with patch("ha_oob_gate.cli.send_unix_socket_request", side_effect=fake_sock):
                    with redirect_stdout(out_cli), redirect_stderr(err_cli):
                        cli_mod.main([
                            "k8s-token",
                            "--role",
                            "jit-fleet-reconciler",
                            "--reason",
                            "Reconcile Fleet bundles",
                        ])
        self.assertEqual(out_cli.getvalue(), "export K8S_JIT_TOKEN=eyJhbGciOiJSUzI1NiJ9.fleet.jwt\n")
        self.assertEqual(seen_cli[-1]["params"]["role"], "jit-fleet-reconciler")
        self.assertEqual(seen_cli[-1]["params"]["namespaces"], ["fleet-local"])

        seen_mcp = []
        mcp_fleet = handle_mcp_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "oob_k8s_token",
                    "arguments": {
                        "role": "jit-fleet-reconciler",
                        "reason": "Reconcile Fleet via MCP",
                    },
                },
            },
            self.config,
            socket_requester=lambda s, p, t: (seen_mcp.append(p) or {"status": "approved", "token": "jwt-fleet-mcp"}),
        )
        self.assertFalse(mcp_fleet["result"]["isError"])
        self.assertEqual(seen_mcp[-1]["params"]["namespaces"], ["fleet-local"])

        mcp_default = handle_mcp_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {
                    "name": "oob_k8s_token",
                    "arguments": {
                        "reason": "Default workload role",
                    },
                },
            },
            self.config,
            socket_requester=lambda s, p, t: (seen_mcp.append(p) or {"status": "approved", "token": "jwt-default-mcp"}),
        )
        self.assertFalse(mcp_default["result"]["isError"])
        self.assertEqual(seen_mcp[-1]["params"]["role"], "jit-workload-operator")
        self.assertEqual(seen_mcp[-1]["params"]["namespaces"], ["default"])

    def test_k8s_token_timeout_alignment_and_blueprint_clear_guards(self) -> None:
        import ha_oob_gate.cli as cli_mod

        cfg_900 = dict(self.config, timeout_seconds=900)
        recorded: list[tuple[dict, float]] = []

        def fake_sock(sock_path, payload, timeout):
            recorded.append((payload, timeout))
            return {
                "status": "approved",
                "request_id": "req-k8s-to-1",
                "caller_nonce": "cnonce-k8s-to-1",
                "token": "eyJhbGciOiJSUzI1NiJ9.to.jwt",
                "service_account": "jit-system:jit-oob-to1",
                "expires_at": "2026-12-15T23:00:00Z",
            }

        with patch.dict(os.environ, {"XDG_RUNTIME_DIR": self.runtime_dir}, clear=False):
            with patch("ha_oob_gate.cli.load_config", return_value=cfg_900):
                # 1. Default `k8s-token` (no `--timeout`) uses daemon `timeout_seconds + 15` (915s, not 315s)
                out1, err1 = io.StringIO(), io.StringIO()
                with patch("ha_oob_gate.cli.send_unix_socket_request", side_effect=fake_sock):
                    with redirect_stdout(out1), redirect_stderr(err1):
                        cli_mod.main(["k8s-token", "--namespaces", "app-ns", "--reason", "Default 15m wait"])
                self.assertEqual(recorded[-1][1], 915.0)
                self.assertNotIn("approval_timeout_seconds", recorded[-1][0]["params"])

                # 2. Explicit `--timeout 120` forwards `approval_timeout_seconds: 120` and uses 135s socket timeout
                out2, err2 = io.StringIO(), io.StringIO()
                with patch("ha_oob_gate.cli.send_unix_socket_request", side_effect=fake_sock):
                    with redirect_stdout(out2), redirect_stderr(err2):
                        cli_mod.main([
                            "k8s-token",
                            "--namespaces",
                            "app-ns",
                            "--timeout",
                            "120",
                            "--reason",
                            "Short 2m wait",
                        ])
                self.assertEqual(recorded[-1][1], 135.0)
                self.assertEqual(recorded[-1][0]["params"]["approval_timeout_seconds"], 120)

                # 3. Invalid `--timeout 0` fails closed immediately
                out3, err3 = io.StringIO(), io.StringIO()
                with redirect_stdout(out3), redirect_stderr(err3):
                    with self.assertRaises(SystemExit) as cm_bad:
                        cli_mod.main([
                            "k8s-token",
                            "--namespaces",
                            "app-ns",
                            "--timeout",
                            "0",
                            "--reason",
                            "Invalid zero timeout",
                        ])
                    self.assertEqual(cm_bad.exception.code, 1)
                self.assertIn("positive integer", err3.getvalue())

                # 4. Socket TimeoutError prints clean banner and exits 1 without unhandled traceback
                out4, err4 = io.StringIO(), io.StringIO()
                with patch("ha_oob_gate.cli.send_unix_socket_request", side_effect=TimeoutError("timed out")):
                    with redirect_stdout(out4), redirect_stderr(err4):
                        with self.assertRaises(SystemExit) as cm_to:
                            cli_mod.main(["k8s-token", "--namespaces", "app-ns", "--reason", "Socket timeout"])
                        self.assertEqual(cm_to.exception.code, 1)
                self.assertEqual(out4.getvalue(), "")
                self.assertIn("Timed out waiting for approval", err4.getvalue())

        # 5. Blueprint guards missing `request_id`/`nonce` on `test`/`clear` webhooks and enforces strict lengths
        bp_text = (Path(REPO_ROOT) / "homeassistant" / "universal_oob_auth_blueprint.yaml").read_text(encoding="utf-8")
        self.assertIn("j.get('request_id')", bp_text)
        self.assertIn("j.get('nonce')", bp_text)
        self.assertNotIn("default(trigger.json.nonce)", bp_text)
        self.assertIn("((oob_ctx.req_id | string) | length) == 36", bp_text)
        self.assertIn("((oob_ctx.approve_nonce | string) | length) == 64", bp_text)
        self.assertIn("((oob_ctx.deny_nonce | string) | length) == 64", bp_text)

    def test_blueprint_ha_native_typing_and_dict_method_safety(self) -> None:
        import ast
        import re
        from types import SimpleNamespace

        bp_text = (Path(REPO_ROOT) / "homeassistant" / "universal_oob_auth_blueprint.yaml").read_text(encoding="utf-8")

        # 1. Stdlib-only invariant: `trigger.json.<attr>` must never look up dict keys via dot notation
        #    (e.g., `trigger.json.clear` resolves to Python's built-in `dict.clear` method in Jinja2!).
        dot_accesses = set(re.findall(r"trigger\.json\.([A-Za-z_][A-Za-z0-9_]*)", bp_text))
        self.assertEqual(dot_accesses, {"get"}, f"Unsafe dot-attribute lookups on trigger.json: {dot_accesses}")
        self.assertIn("trigger.json.get('clear', false) == true", bp_text)
        self.assertIn("(oob_ctx.cb_port | string) in ['8443', '8080', '30843']", bp_text)
        self.assertIn("wait.trigger.event.context.user_id", bp_text)

        # 2. Full Home Assistant `parse_result=True` (`ast.literal_eval`) template simulation when PyYAML + Jinja2 exist
        if importlib.util.find_spec("yaml") is None or importlib.util.find_spec("jinja2") is None:
            return

        import jinja2
        import yaml

        class _HaSafeLoader(yaml.SafeLoader):
            pass

        for tag in ("!input", "!secret"):
            _HaSafeLoader.add_constructor(tag, lambda loader, node: f"{node.tag}:{node.value}")

        bp = yaml.load(bp_text, Loader=_HaSafeLoader)
        env = jinja2.Environment()

        def ha_render(val, ctx: dict):
            if not isinstance(val, str) or ("{{" not in val and "{%" not in val):
                return val
            rendered = env.from_string(val).render(**ctx).strip()
            if rendered.lower() == "true":
                return True
            if rendered.lower() == "false":
                return False
            try:
                return ast.literal_eval(rendered)
            except (ValueError, SyntaxError, MemoryError, RecursionError):
                return rendered

        def eval_variables(trigger_json, inputs: dict | None = None) -> dict:
            inp = {
                "notify_service": "notify.mobile_app_test",
                "callback_service": "rest_command.oob_gate_callback",
                "timeout_minutes": 15,
                "allowed_callback_hosts": "192.0.2.20,oob-gate.example.com",
                "allowed_approver_user_id": "123456789012345678901234567890e2",
                "allowed_device_id": "99999999999999999999999999999999",
            }
            if inputs:
                inp.update(inputs)
            ctx: dict = {
                "trigger": SimpleNamespace(json=trigger_json),
                "now": lambda: SimpleNamespace(timestamp=lambda: 1797378000.0),
                "repeat": SimpleNamespace(index=1),
            }
            for var_name, raw_expr in bp["variables"].items():
                if isinstance(raw_expr, str) and raw_expr.startswith("!input:"):
                    ctx[var_name] = inp[raw_expr.split(":", 1)[1]]
                else:
                    ctx[var_name] = ha_render(raw_expr, ctx)
            return ctx

        actions = bp["actions"]

        # Case A: Connectivity probe `{"test": True}` stops cleanly at action/0
        ctx_test = eval_variables({"test": True, "message": "ha-oob-gate connectivity test"})
        self.assertFalse(ha_render(actions[0]["value_template"], ctx_test))

        # Case B: Cancellation `{"clear": True, ...}` enters action/1 instead of hitting `dict.clear`!
        ctx_clear = eval_variables(
            {
                "clear": True,
                "action": "clear_notification",
                "request_id": "9fd23265-b6c9-4644-bbc1-081a955a0447",
                "tag": "oob_9fd23265-b6c9-4644-bbc1-081a955a0447",
                "hostname": "bastion-host",
                "message": "clear_notification",
            }
        )
        self.assertTrue(ha_render(actions[0]["value_template"], ctx_clear))
        self.assertTrue(ha_render(actions[1]["if"][0]["value_template"], ctx_clear))
        self.assertTrue(ha_render(actions[1]["then"][0]["if"][0]["value_template"], ctx_clear))

        # Case C: Approval request with integer `callback_port: 8443` and float-like hex (`0E12`, `00...0e2`)
        approve_nonce = "0" * 62 + "e2"
        deny_nonce = "f" * 64
        ctx_req = eval_variables(
            {
                "request_id": "9fd23265-b6c9-4644-bbc1-081a955a0447",
                "approve_nonce": approve_nonce,
                "deny_nonce": deny_nonce,
                "module": "k8s_token",
                "verify_code": "0E12",
                "hostname": "bastion-host",
                "callback_scheme": "http",
                "callback_host": "192.0.2.20",
                "callback_port": 8443,
            }
        )
        self.assertTrue(ha_render(actions[0]["value_template"], ctx_req))
        self.assertFalse(ha_render(actions[1]["if"][0]["value_template"], ctx_req))
        self.assertTrue(ha_render(actions[2]["value_template"], ctx_req))
        ctx_port_30843 = eval_variables(
            {
                "request_id": "9fd23265-b6c9-4644-bbc1-081a955a0447",
                "approve_nonce": approve_nonce,
                "deny_nonce": deny_nonce,
                "module": "k8s_token",
                "verify_code": "0E12",
                "hostname": "bastion-host",
                "callback_scheme": "https",
                "callback_host": "192.0.2.20",
                "callback_port": 30843,
            }
        )
        self.assertTrue(ha_render(actions[2]["value_template"], ctx_port_30843))
        ctx_port_9999 = eval_variables(
            {
                "request_id": "9fd23265-b6c9-4644-bbc1-081a955a0447",
                "approve_nonce": approve_nonce,
                "deny_nonce": deny_nonce,
                "module": "k8s_token",
                "verify_code": "0E12",
                "hostname": "bastion-host",
                "callback_scheme": "https",
                "callback_host": "192.0.2.20",
                "callback_port": 9999,
            }
        )
        self.assertFalse(ha_render(actions[2]["value_template"], ctx_port_9999))
        self.assertEqual(ctx_req["approve_btn_title"], "Approve [0E12]")
        notify_step = actions[3]["repeat"]["sequence"][1]
        self.assertEqual(ha_render(notify_step["data"]["data"]["critical_text"], ctx_req), "#0E12")

        # Verify `wait.trigger.event.context.user_id` check accepts matching user and rejects wrong user
        until_tpl = actions[3]["repeat"]["until"][0]["value_template"]
        approve_choose_tpl = actions[4]["choose"][1]["conditions"][0]["value_template"]

        ctx_wrong_user = dict(
            ctx_req,
            wait=SimpleNamespace(
                trigger=SimpleNamespace(
                    event=SimpleNamespace(
                        event_type="mobile_app_notification_action",
                        data={"action": f"APPROVE_OOB_{approve_nonce[:24]}", "device_id": "99999999999999999999999999999999"},
                        context=SimpleNamespace(user_id="00000000000000000000000000000000"),
                    )
                )
            ),
        )
        self.assertFalse(ha_render(until_tpl, ctx_wrong_user))
        self.assertFalse(ha_render(approve_choose_tpl, ctx_wrong_user))

        ctx_right_user = dict(
            ctx_req,
            wait=SimpleNamespace(
                trigger=SimpleNamespace(
                    event=SimpleNamespace(
                        event_type="mobile_app_notification_action",
                        data={"action": f"APPROVE_OOB_{approve_nonce[:24]}", "device_id": "99999999999999999999999999999999"},
                        context=SimpleNamespace(user_id="123456789012345678901234567890e2"),
                    )
                )
            ),
        )
        self.assertTrue(ha_render(until_tpl, ctx_right_user))
        self.assertTrue(ha_render(approve_choose_tpl, ctx_right_user))


if __name__ == "__main__":
    unittest.main(verbosity=2)
