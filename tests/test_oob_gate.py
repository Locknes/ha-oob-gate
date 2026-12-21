"""
test_oob_gate.py - Unit and adversarial tests for ha-oob-gate v5.7.0 hardening:
- `k8s_allowed_namespaces` allowlist enforcement and fail-closed behavior
- `github_token` `allowed_owners`, `denied_repos`, and `force_oob_write` policies
- Remote HTTP/HTTPS MCP broker transport (`send_http_broker_request`) and `HA_OOB_ALLOWED_TOOLS` filtering
"""

from __future__ import annotations

import json
import os
import queue
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List
from unittest.mock import patch

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from ha_oob_gate.daemon import GateEngine, make_http_handler
from ha_oob_gate.mcp_server import (
    _build_http_ssl_context,
    dispatch_mcp_tool_call,
    handle_mcp_jsonrpc_message,
    run_mcp_stdio_server,
    send_http_broker_request,
)
from ha_oob_gate.modules import CallerInfo, discover_modules


class TestK8sAllowedNamespaces(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.config: Dict[str, Any] = {
            "ha_url": "https://homeassistant.example.com",
            "ha_trusted_ip": "192.0.2.10",
            "webhook_id": "a" * 32,
            "callback_host": "192.0.2.20",
            "callback_port": 8443,
            "listen_port": 8443,
            "timeout_seconds": 30,
            "hmac_key_path": os.path.join(self.tmp_dir.name, "hmac.key"),
            "ticket_dir": os.path.join(self.tmp_dir.name, "tickets"),
            "socket_path": os.path.join(self.tmp_dir.name, "daemon.sock"),
        }
        self.engine = GateEngine(self.config)
        self.k8s_mod = self.engine.modules["k8s_token"]
        self.caller = CallerInfo(uid=1001, gid=1001, pid=5001, username="dev-agent", is_root=False)

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_allowed_namespaces_permits_listed_and_denies_unlisted(self) -> None:
        cfg = dict(self.config, k8s_allowed_namespaces=[" app-a ", "app-b", ""])
        self.assertTrue(
            self.k8s_mod.validate(
                {"role": "jit-workload-operator", "namespaces": ["app-a"], "reason": "deploy a"},
                self.caller,
                cfg,
            )[0]
        )
        self.assertTrue(
            self.k8s_mod.validate(
                {"role": "view", "namespaces": ["app-a", "app-b"], "reason": "inspect"},
                self.caller,
                cfg,
            )[0]
        )
        ok_disallowed, msg = self.k8s_mod.validate(
            {"role": "jit-workload-operator", "namespaces": ["app-c"], "reason": "disallowed"},
            self.caller,
            cfg,
        )
        self.assertFalse(ok_disallowed)
        self.assertIn("k8s_allowed_namespaces", msg)

        ok_mixed, _ = self.k8s_mod.validate(
            {"role": "jit-workload-operator", "namespaces": ["app-a", "app-c"], "reason": "mixed"},
            self.caller,
            cfg,
        )
        self.assertFalse(ok_mixed)

    def test_allowed_namespaces_empty_or_non_list_fails_closed(self) -> None:
        for bad_val in ([], ["   ", 123, None], "app-a", {"app-a": True}):
            cfg = dict(self.config, k8s_allowed_namespaces=bad_val)
            ok, msg = self.k8s_mod.validate(
                {"role": "view", "namespaces": ["app-a"], "reason": "fail closed"},
                self.caller,
                cfg,
            )
            self.assertFalse(ok, f"Expected fail-closed for k8s_allowed_namespaces={bad_val!r}")
            self.assertIn("k8s_allowed_namespaces", msg)

    def test_protected_namespaces_remain_blocked_even_if_allowlisted(self) -> None:
        cfg = dict(self.config, k8s_allowed_namespaces=["kube-system", "fleet-local", "app-a"])
        for blocked_ns in ("kube-system", "fleet-local"):
            ok, _ = self.k8s_mod.validate(
                {"role": "jit-workload-operator", "namespaces": [blocked_ns], "reason": "must block"},
                self.caller,
                cfg,
            )
            self.assertFalse(ok)

    def test_none_or_unset_preserves_legacy_behavior(self) -> None:
        for cfg in (self.config, dict(self.config, k8s_allowed_namespaces=None)):
            self.assertTrue(
                self.k8s_mod.validate(
                    {"role": "view", "namespaces": ["default"], "reason": "legacy default"},
                    self.caller,
                    cfg,
                )[0]
            )
            self.assertFalse(
                self.k8s_mod.validate(
                    {"role": "view", "namespaces": ["kube-system"], "reason": "protected"},
                    self.caller,
                    cfg,
                )[0]
            )

    def test_jit_fleet_reconciler_bypasses_allowed_namespaces_for_fleet_local_only(self) -> None:
        for allow_val in (["app-a"], []):
            cfg = dict(self.config, k8s_allowed_namespaces=allow_val)
            self.assertTrue(
                self.k8s_mod.validate(
                    {"role": "jit-fleet-reconciler", "namespaces": ["fleet-local"], "reason": "reconcile"},
                    self.caller,
                    cfg,
                )[0]
            )
            self.assertFalse(
                self.k8s_mod.validate(
                    {"role": "jit-fleet-reconciler", "namespaces": ["app-a"], "reason": "wrong ns"},
                    self.caller,
                    cfg,
                )[0]
            )


class TestGitHubTokenHardening(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.pem_path = os.path.join(self.tmp_dir.name, "gh_app.pem")
        self.pat_path = os.path.join(self.tmp_dir.name, "github_push_pat")
        with open(self.pem_path, "w", encoding="utf-8") as f:
            f.write("-----BEGIN RSA PRIVATE KEY-----\nfake\n-----END RSA PRIVATE KEY-----\n")
        with open(self.pat_path, "w", encoding="utf-8") as f:
            f.write("ghp_fake_pat\n")
        self.caller = CallerInfo(uid=1001, gid=1001, pid=5010, username="dev-agent", is_root=False)
        self.base_config: Dict[str, Any] = {
            "ha_url": "https://homeassistant.example.com",
            "ha_trusted_ip": "192.0.2.10",
            "webhook_id": "b" * 32,
            "callback_host": "192.0.2.20",
            "callback_port": 8443,
            "listen_port": 8443,
            "timeout_seconds": 30,
            "hmac_key_path": os.path.join(self.tmp_dir.name, "hmac.key"),
            "ticket_dir": os.path.join(self.tmp_dir.name, "tickets"),
            "socket_path": os.path.join(self.tmp_dir.name, "daemon.sock"),
            "max_requests_per_10m": 20,
        }

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def _make_gh_config(self, **gh_overrides: Any) -> Dict[str, Any]:
        cfg = dict(self.base_config)
        mod_cfg = {
            "app_id": "12345",
            "installation_id": "999",
            "private_key_path": self.pem_path,
            "vault_pat_path": self.pat_path,
            "allow_vault_pat_fallback": False,
            "default_repo_policy": "deny",
        }
        mod_cfg.update(gh_overrides)
        cfg["module_config"] = {"github_token": mod_cfg}
        return cfg

    def test_allowed_owners_and_denied_repos_reject_before_api_call(self) -> None:
        cfg = self._make_gh_config(
            allowed_owners=["Example-Org", "trusted-user"],
            denied_repos=["Example-Org/Secrets-Repo.git", "trusted-user/infra"],
        )
        engine = GateEngine(cfg)

        def fake_api(url: str, token: str, method: str = "GET", payload: Any = None):
            if url.endswith("/access_tokens") and method == "POST":
                return 201, {"token": "ghs_tok", "expires_at": "2026-12-20T20:00:00Z"}
            if url.endswith("/topics"):
                return 200, {"names": ["oob-write"]}
            if url.endswith("/properties/values"):
                return 200, []
            return 204, {}

        with patch("ha_oob_gate.modules.github_token.create_github_app_jwt", return_value="fake.jwt") as jwt_mock:
            with patch("ha_oob_gate.modules.github_token._github_api_request", side_effect=fake_api) as api_mock:
                # Disallowed owner rejected before JWT signing / GitHub API call
                res_owner = engine.submit_and_wait(
                    "github_token",
                    {"repo": "other-org/app", "permission": "read", "reason": "bad owner"},
                    self.caller,
                    wait_seconds=0,
                )
                self.assertEqual(res_owner["code"], 403)
                self.assertIn("allowed_owners", res_owner["message"])
                jwt_mock.assert_not_called()
                api_mock.assert_not_called()

                # Denied repo (case-insensitive, with .git suffix normalization) rejected before API call
                res_denied = engine.submit_and_wait(
                    "github_token",
                    {"repo": "example-org/secrets-repo", "permission": "read", "reason": "denied repo"},
                    self.caller,
                    wait_seconds=0,
                )
                self.assertEqual(res_denied["code"], 403)
                self.assertIn("denied_repos", res_denied["message"])
                jwt_mock.assert_not_called()
                api_mock.assert_not_called()

                res_denied_git = engine.submit_and_wait(
                    "github_token",
                    {"repo": "TRUSTED-USER/INFRA.git", "permission": "write", "reason": "denied with .git"},
                    self.caller,
                    wait_seconds=0,
                )
                self.assertEqual(res_denied_git["code"], 403)
                jwt_mock.assert_not_called()
                api_mock.assert_not_called()

                # Allowed owner + non-denied repo succeeds (case-insensitive owner match)
                res_ok = engine.submit_and_wait(
                    "github_token",
                    {"repo": "example-org/public-app", "permission": "read", "reason": "allowed"},
                    self.caller,
                    wait_seconds=0,
                )
                self.assertEqual(res_ok["status"], "approved")
                self.assertTrue(res_ok["auto_approved"])
                jwt_mock.assert_called()
                api_mock.assert_called()

    def test_allowed_owners_and_denied_repos_also_block_vault_pat_fallback(self) -> None:
        cfg = self._make_gh_config(
            app_id="",
            allow_vault_pat_fallback=True,
            allowed_owners=["example-org"],
            denied_repos=["example-org/blocked"],
        )
        engine = GateEngine(cfg)
        gh_mod = engine.modules["github_token"]
        self.assertFalse(gh_mod.validate({"repo": "evil-org/repo", "reason": "owner"}, self.caller, cfg)[0])
        self.assertFalse(gh_mod.validate({"repo": "example-org/blocked", "reason": "denied"}, self.caller, cfg)[0])
        self.assertTrue(gh_mod.validate({"repo": "example-org/allowed", "reason": "ok"}, self.caller, cfg)[0])

    def test_force_oob_write_promotes_auto_write_only(self) -> None:
        cfg = self._make_gh_config(force_oob_write=True)
        engine = GateEngine(cfg)
        gh_mod = engine.modules["github_token"]

        def make_fake_api(topics: List[str]):
            def fake_api(url: str, token: str, method: str = "GET", payload: Any = None):
                if url.endswith("/access_tokens") and method == "POST":
                    return 201, {"token": "ghs_tok", "expires_at": "2026-12-20T20:00:00Z"}
                if url.endswith("/topics"):
                    return 200, {"names": topics}
                if url.endswith("/properties/values"):
                    return 200, []
                return 204, {}

            return fake_api

        with patch("ha_oob_gate.modules.github_token.create_github_app_jwt", return_value="fake.jwt"):
            # 1. oob-write + write -> promoted to oob
            with patch("ha_oob_gate.modules.github_token._github_api_request", side_effect=make_fake_api(["oob-write"])):
                params_w = {"repo": "example-org/app", "permission": "write", "reason": "push"}
                self.assertTrue(gh_mod.validate(params_w, self.caller, cfg)[0])
                self.assertEqual(params_w["_gh_decision"], "oob")
                self.assertIn("force_oob_write", params_w["_gh_policy_reason"])
                self.assertFalse(gh_mod.can_auto_approve(params_w, self.caller, cfg))

                with patch("ha_oob_gate.daemon.trigger_ha_webhook", return_value=True):
                    pending = engine.submit_and_wait(
                        "github_token",
                        {"repo": "example-org/app", "permission": "write", "reason": "push"},
                        self.caller,
                        wait_seconds=0,
                    )
                self.assertEqual(pending["code"], 202)
                self.assertEqual(pending["status"], "pending")

                # 2. oob-write + read -> remains auto
                read_res = engine.submit_and_wait(
                    "github_token",
                    {"repo": "example-org/app", "permission": "read", "reason": "read"},
                    self.caller,
                    wait_seconds=0,
                )
                self.assertEqual(read_res["status"], "approved")
                self.assertTrue(read_res["auto_approved"])

            # 3. oob-deny + write -> remains deny
            with patch("ha_oob_gate.modules.github_token._github_api_request", side_effect=make_fake_api(["oob-deny"])):
                deny_res = engine.submit_and_wait(
                    "github_token",
                    {"repo": "example-org/app", "permission": "write", "reason": "denied"},
                    self.caller,
                    wait_seconds=0,
                )
                self.assertEqual(deny_res["code"], 403)

            # 4. oob-oob + write -> remains oob (no duplicate suffix)
            with patch("ha_oob_gate.modules.github_token._github_api_request", side_effect=make_fake_api(["oob-oob"])):
                params_oob = {"repo": "example-org/app", "permission": "write", "reason": "already oob"}
                self.assertTrue(gh_mod.validate(params_oob, self.caller, cfg)[0])
                self.assertEqual(params_oob["_gh_decision"], "oob")
                self.assertNotIn("force_oob_write", params_oob["_gh_policy_reason"])

        # 5. Default (force_oob_write unset/False): oob-write + write stays auto
        default_cfg = self._make_gh_config()
        default_engine = GateEngine(default_cfg)
        with patch("ha_oob_gate.modules.github_token.create_github_app_jwt", return_value="fake.jwt"):
            with patch("ha_oob_gate.modules.github_token._github_api_request", side_effect=make_fake_api(["oob-write"])):
                auto_w = default_engine.submit_and_wait(
                    "github_token",
                    {"repo": "example-org/app", "permission": "write", "reason": "auto default"},
                    self.caller,
                    wait_seconds=0,
                )
                self.assertEqual(auto_w["status"], "approved")
                self.assertTrue(auto_w["auto_approved"])


class TestRemoteHttpMcpAndAllowlist(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.token_file = os.path.join(self.tmp_dir.name, "sa.token")
        with open(self.token_file, "w", encoding="utf-8") as f:
            f.write("k8s-sa-test-token\n")
        self.config: Dict[str, Any] = {
            "timeout_seconds": 10,
            "socket_path": os.path.join(self.tmp_dir.name, "nonexistent.sock"),
        }

        state: Dict[str, Any] = {
            "requests": [],
            "poll_count": {},
            "mode": "poll_approve",
        }
        self.state = state

        class MockBrokerHandler(BaseHTTPRequestHandler):
            def _send(self, code: int, body: Dict[str, Any]) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                state["requests"].append(("GET", parsed.path, parsed.query, self.headers.get("Authorization", "")))
                if parsed.path.startswith("/v1/requests/"):
                    req_id = parsed.path.rsplit("/", 1)[-1]
                    qs = urllib.parse.parse_qs(parsed.query)
                    nonce = (qs.get("caller_nonce") or [""])[0]
                    if nonce != "nonce-202":
                        self._send(403, {"error": "invalid caller_nonce"})
                        return
                    count = state["poll_count"].get(req_id, 0) + 1
                    state["poll_count"][req_id] = count
                    mode = state["mode"]
                    if mode == "poll_denied":
                        self._send(200, {"status": "denied"})
                        return
                    if count == 1:
                        self._send(200, {"status": "pending"})
                    elif count == 2:
                        self._send(200, {"status": "processing"})
                    else:
                        # Intentionally omit request_id and caller_nonce to verify preservation
                        self._send(200, {"status": "approved", "token": "jwt-from-poll"})
                    return
                self._send(404, {"error": "not found"})

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
                auth = self.headers.get("Authorization", "")
                state["requests"].append(("POST", self.path, body, auth))
                if auth != "Bearer k8s-sa-test-token":
                    self._send(401, {"error": "unauthorized"})
                    return

                if self.path == "/v1/request":
                    mode = state["mode"]
                    if mode == "auto_200":
                        self._send(
                            200,
                            {
                                "status": "approved",
                                "request_id": "req-auto-1",
                                "caller_nonce": "nonce-auto-1",
                                "token": "ghs_auto",
                                "auto_approved": True,
                            },
                        )
                    elif mode == "err_403":
                        self._send(403, {"status": "error", "message": "Forbidden by policy"})
                    elif mode == "err_429":
                        self._send(429, {"error": "Rate limit exceeded"})
                    elif mode == "self_update":
                        self._send(
                            200,
                            {
                                "status": "approved",
                                "restarting": True,
                                "target_commit": "0123456789abcdef",
                            },
                        )
                    else:
                        self._send(
                            202,
                            {
                                "status": "pending",
                                "request_id": "req-202",
                                "caller_nonce": "nonce-202",
                                "verify_code": "AB12",
                            },
                        )
                    return

                if self.path == "/v1/revoke":
                    if body.get("request_id") == "req-202" and body.get("caller_nonce") == "nonce-202":
                        self._send(200, {"status": "revoked", "request_id": "req-202"})
                    else:
                        self._send(404, {"error": "lease not found"})
                    return

                if self.path == "/v1/ha-proxy":
                    self._send(
                        200,
                        {
                            "status": "ok",
                            "http_status": 200,
                            "data": {"echo_path": body.get("path"), "echo_method": body.get("method")},
                        },
                    )
                    return

                self._send(404, {"error": "not found"})

            def log_message(self, format: str, *args: Any) -> None:
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), MockBrokerHandler)
        self.port = self.server.server_address[1]
        self.broker_url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.tmp_dir.cleanup()

    def test_send_http_broker_request_poll_auto_errors_revoke_and_ha_proxy(self) -> None:
        # 1. 202 pending -> processing -> approved preserves request_id & caller_nonce
        self.state["mode"] = "poll_approve"
        res = send_http_broker_request(
            self.broker_url,
            {"action": "module_request", "module": "k8s_token", "params": {"namespaces": ["app-a"], "reason": "test"}},
            timeout=10.0,
            token_file=self.token_file,
        )
        self.assertEqual(res["status"], "approved")
        self.assertEqual(res["token"], "jwt-from-poll")
        self.assertEqual(res["request_id"], "req-202")
        self.assertEqual(res["caller_nonce"], "nonce-202")
        self.assertTrue(any("wait=20" in r[2] for r in self.state["requests"] if r[0] == "GET"))

        # 2. 202 -> denied
        self.state["mode"] = "poll_denied"
        denied = send_http_broker_request(
            self.broker_url,
            {"action": "module_request", "module": "k8s_token", "params": {"namespaces": ["app-a"], "reason": "deny"}},
            timeout=10.0,
            token_file=self.token_file,
        )
        self.assertEqual(denied["status"], "denied")
        self.assertEqual(denied["request_id"], "req-202")
        self.assertEqual(denied["caller_nonce"], "nonce-202")

        # 3. Immediate 200 auto-approved
        self.state["mode"] = "auto_200"
        auto_res = send_http_broker_request(
            self.broker_url,
            {"action": "module_request", "module": "github_token", "params": {"repo": "org/r", "reason": "auto"}},
            timeout=10.0,
            token_file=self.token_file,
        )
        self.assertEqual(auto_res["status"], "approved")
        self.assertTrue(auto_res["auto_approved"])
        self.assertEqual(auto_res["token"], "ghs_auto")

        # 4. Immediate 403 and 429 error normalization
        self.state["mode"] = "err_403"
        err403 = send_http_broker_request(
            self.broker_url,
            {"action": "module_request", "module": "k8s_token", "params": {}},
            timeout=10.0,
            token_file=self.token_file,
        )
        self.assertEqual(err403["status"], "error")
        self.assertEqual(err403["code"], 403)
        self.assertIn("Forbidden", err403["message"])

        self.state["mode"] = "err_429"
        err429 = send_http_broker_request(
            self.broker_url,
            {"action": "module_request", "module": "k8s_token", "params": {}},
            timeout=10.0,
            token_file=self.token_file,
        )
        self.assertEqual(err429["status"], "error")
        self.assertEqual(err429["code"], 429)
        self.assertIn("Rate limit", err429["message"])

        # 5. Revoke & HA proxy
        rev_ok = send_http_broker_request(
            self.broker_url,
            {"action": "revoke", "request_id": "req-202", "caller_nonce": "nonce-202"},
            timeout=10.0,
            token_file=self.token_file,
        )
        self.assertEqual(rev_ok["status"], "revoked")

        rev_bad = send_http_broker_request(
            self.broker_url,
            {"action": "revoke", "request_id": "req-202", "caller_nonce": "wrong"},
            timeout=10.0,
            token_file=self.token_file,
        )
        self.assertEqual(rev_bad["status"], "error")
        self.assertEqual(rev_bad["code"], 404)

        proxy_ok = send_http_broker_request(
            self.broker_url,
            {
                "action": "ha_proxy_call",
                "request_id": "req-202",
                "caller_nonce": "nonce-202",
                "method": "GET",
                "path": "/api/states",
                "body": None,
            },
            timeout=10.0,
            token_file=self.token_file,
        )
        self.assertEqual(proxy_ok["status"], "ok")
        self.assertEqual(proxy_ok["data"]["echo_path"], "/api/states")

        # 6. Rejects non-http(s) URL scheme
        bad_scheme = send_http_broker_request(
            "file:///etc/passwd",
            {"action": "revoke", "request_id": "x", "caller_nonce": "y"},
            timeout=5.0,
            token_file=self.token_file,
        )
        self.assertEqual(bad_scheme["status"], "error")
        self.assertEqual(bad_scheme["code"], 400)

    def test_dispatch_uses_http_broker_env_and_skips_unix_socket_for_self_update(self) -> None:
        env = {
            "HA_OOB_BROKER_URL": self.broker_url,
            "HA_OOB_TOKEN_FILE": self.token_file,
            "HA_OOB_ALLOWED_TOOLS": "",
        }
        with patch.dict(os.environ, env, clear=False):
            # oob_github_create_repo via HTTP
            self.state["mode"] = "poll_approve"
            repo_res = dispatch_mcp_tool_call(
                "oob_github_create_repo",
                {"repo": "example-org/new-repo", "reason": "create remotely"},
                self.config,
            )
            self.assertFalse(repo_res["isError"])
            parsed = json.loads(repo_res["content"][0]["text"])
            self.assertEqual(parsed["request_id"], "req-202")
            self.assertEqual(parsed["caller_nonce"], "nonce-202")

            # oob_self_update via HTTP must NOT touch wait_for_restarted_daemon_commit / Unix socket
            self.state["mode"] = "self_update"
            with patch(
                "ha_oob_gate.cli.wait_for_restarted_daemon_commit",
                side_effect=AssertionError("Must not poll Unix socket in HTTP broker mode"),
            ):
                upd_res = dispatch_mcp_tool_call("oob_self_update", {"reason": "update"}, self.config)
            self.assertFalse(upd_res["isError"])

            # oob_ha_api_call & oob_revoke via HTTP
            ha_res = dispatch_mcp_tool_call(
                "oob_ha_api_call",
                {"request_id": "req-202", "caller_nonce": "nonce-202", "method": "GET", "path": "/api/config"},
                self.config,
            )
            self.assertFalse(ha_res["isError"])

            rev_res = dispatch_mcp_tool_call(
                "oob_revoke",
                {"request_id": "req-202", "caller_nonce": "nonce-202"},
                self.config,
            )
            self.assertFalse(rev_res["isError"])

    def test_https_cacert_verification_enforced(self) -> None:
        cert_path = os.path.join(self.tmp_dir.name, "broker.crt")
        key_path = os.path.join(self.tmp_dir.name, "broker.key")
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-sha256",
                "-days",
                "1",
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=DNS:localhost,IP:127.0.0.1",
                "-keyout",
                key_path,
                "-out",
                cert_path,
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        ctx = _build_http_ssl_context("https://127.0.0.1:8443", cert_path)
        self.assertIsNotNone(ctx)
        assert ctx is not None
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)

        with patch("ha_oob_gate.mcp_server.ssl.create_default_context", wraps=ssl.create_default_context) as spy_ctx:
            _build_http_ssl_context("https://127.0.0.1:8443", cert_path)
            spy_ctx.assert_called_once_with(cafile=cert_path)

    def test_allowed_tools_filtering_on_list_and_call(self) -> None:
        env = {
            "HA_OOB_BROKER_URL": self.broker_url,
            "HA_OOB_TOKEN_FILE": self.token_file,
            "HA_OOB_ALLOWED_TOOLS": "oob_k8s_token, oob_revoke",
        }
        cfg_with_fallback = dict(self.config, allowed_tools=["oob_sudo_batch"])
        with patch.dict(os.environ, env, clear=False):
            # tools/list filtered strictly to env allowlist (env takes precedence over config)
            list_resp = handle_mcp_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                cfg_with_fallback,
            )
            listed_names = [t["name"] for t in list_resp["result"]["tools"]]
            self.assertEqual(set(listed_names), {"oob_k8s_token", "oob_revoke"})

            # Disallowed tool fails closed before making any HTTP call
            self.state["requests"].clear()
            denied_call = handle_mcp_jsonrpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "oob_sudo_batch", "arguments": {"script": "id", "reason": "blocked"}},
                },
                cfg_with_fallback,
            )
            self.assertTrue(denied_call["result"]["isError"])
            self.assertEqual(self.state["requests"], [])

            # Unknown tool fails closed too
            unknown_call = dispatch_mcp_tool_call("oob_nonexistent", {}, cfg_with_fallback)
            self.assertTrue(unknown_call["isError"])

            # Allowed tool executes normally
            self.state["mode"] = "poll_approve"
            allowed_call = handle_mcp_jsonrpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "oob_k8s_token", "arguments": {"namespaces": ["app-a"], "reason": "ok"}},
                },
                cfg_with_fallback,
            )
            self.assertFalse(allowed_call["result"]["isError"])

        # Fallback to config["allowed_tools"] when env var is unset
        with patch.dict(os.environ, {"HA_OOB_ALLOWED_TOOLS": ""}, clear=False):
            list_fb = handle_mcp_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}},
                dict(self.config, allowed_tools=["oob_confirm"]),
            )
            self.assertEqual([t["name"] for t in list_fb["result"]["tools"]], ["oob_confirm"])
            blocked_fb = dispatch_mcp_tool_call("oob_k8s_token", {"namespaces": ["app-a"], "reason": "no"}, dict(self.config, allowed_tools=["oob_confirm"]))
            self.assertTrue(blocked_fb["isError"])


class TestStrictEnabledModules(unittest.TestCase):
    def test_discover_modules_strict_excludes_companion_github_repo_tier(self) -> None:
        # Default (strict=False) keeps backwards-compatible auto-enabling of github_repo_tier
        compat_mods = discover_modules(["github_repo_create"])
        self.assertEqual(set(compat_mods.keys()), {"github_repo_create", "github_repo_tier"})

        # Strict mode loads ONLY the explicitly requested modules
        strict_mods = discover_modules(["github_repo_create"], strict=True)
        self.assertEqual(set(strict_mods.keys()), {"github_repo_create"})
        self.assertNotIn("github_repo_tier", strict_mods)

        with tempfile.TemporaryDirectory() as tmp_dir:
            base_cfg = {
                "hmac_key_path": os.path.join(tmp_dir, "hmac.key"),
                "enabled_modules": ["github_repo_create"],
            }
            compat_engine = GateEngine(dict(base_cfg))
            self.assertIn("github_repo_tier", compat_engine.modules)

            strict_engine = GateEngine(dict(base_cfg, strict_enabled_modules=True))
            self.assertEqual(set(strict_engine.modules.keys()), {"github_repo_create"})


class TestCancelPendingRequestEndpoint(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.config: Dict[str, Any] = {
            "ha_url": "https://homeassistant.example.com",
            "ha_trusted_ip": "192.0.2.10",
            "webhook_id": "a" * 32,
            "callback_host": "192.0.2.20",
            "callback_port": 30843,
            "tls_enabled": False,
            "hmac_key_path": os.path.join(self.tmp_dir.name, "hmac.key"),
            "audit_log_path": os.path.join(self.tmp_dir.name, "audit.log"),
            "enabled_modules": ["generic_confirm"],
            "strict_enabled_modules": True,
            "timeout_seconds": 900,
        }
        self.engine = GateEngine(self.config)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), make_http_handler(self.engine))
        self.port = self.server.server_address[1]
        self.broker_url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.caller = CallerInfo(
            uid=0,
            gid=0,
            pid=0,
            username="hermes-agent",
            is_root=False,
            source="http_k8s_token",
            k8s_identity="system:serviceaccount:hermes:hermes-agent",
        )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.tmp_dir.cleanup()

    def _post_cancel(self, payload: Dict[str, Any]) -> tuple[int, Dict[str, Any]]:
        req = urllib.request.Request(
            f"{self.broker_url}/v1/cancel",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Authorization": "Bearer test-sa-jwt", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    def test_cancel_endpoint_auth_wakes_poller_cleans_up_and_clears_ha(self) -> None:
        webhooks: List[Dict[str, Any]] = []
        cleaned: List[Dict[str, Any]] = []
        mod = self.engine.modules["generic_confirm"]

        with patch("ha_oob_gate.daemon.trigger_ha_webhook", side_effect=lambda _c, p: (webhooks.append(p) or True)), patch(
            "ha_oob_gate.daemon.verify_k8s_bearer_token", return_value=(True, self.caller, "ok")
        ), patch.object(mod, "cleanup_pending_request", side_effect=lambda p: cleaned.append(p)):
            submitted = self.engine.submit_and_wait(
                "generic_confirm",
                {"summary": "Deploy test", "reason": "Verify cancel"},
                self.caller,
                wait_seconds=0,
            )
            self.assertEqual(submitted["status"], "pending")
            req_id = submitted["request_id"]
            caller_nonce = submitted["caller_nonce"]

            # Start long-poll GET /v1/requests/<id>?wait=20
            poll_result: Dict[str, Any] = {}
            poll_done = threading.Event()

            def _poller() -> None:
                url = (
                    f"{self.broker_url}/v1/requests/{urllib.parse.quote(req_id, safe='')}"
                    f"?caller_nonce={urllib.parse.quote(caller_nonce, safe='')}&wait=20"
                )
                with urllib.request.urlopen(url, timeout=10.0) as resp:
                    poll_result["code"] = resp.status
                    poll_result["body"] = json.loads(resp.read().decode("utf-8"))
                poll_done.set()

            t = threading.Thread(target=_poller, daemon=True)
            t.start()
            time.sleep(0.15)

            # Wrong caller_nonce -> 403
            code_bad, _ = self._post_cancel({"request_id": req_id, "caller_nonce": "wrong"})
            self.assertEqual(code_bad, 403)
            self.assertFalse(poll_done.is_set())

            # Unknown request_id -> 404
            code_missing, _ = self._post_cancel({"request_id": "00000000-0000-0000-0000-000000000000", "caller_nonce": caller_nonce})
            self.assertEqual(code_missing, 404)

            # Valid cancel -> 200, wakes poller in < 2s, calls cleanup_pending_request, sends clear webhook
            t0 = time.monotonic()
            code_ok, body_ok = self._post_cancel({"request_id": req_id, "caller_nonce": caller_nonce})
            self.assertEqual(code_ok, 200)
            self.assertEqual(body_ok["status"], "cancelled")
            self.assertTrue(poll_done.wait(timeout=2.0), "Poller did not wake within 2s of cancel")
            self.assertLess(time.monotonic() - t0, 2.0)
            self.assertEqual(poll_result["code"], 200)
            self.assertEqual(poll_result["body"]["status"], "cancelled")
            self.assertEqual(len(cleaned), 1)
            clear_hooks = [w for w in webhooks if w.get("clear") is True and w.get("request_id") == req_id]
            self.assertEqual(len(clear_hooks), 1)


class _QueueStdin:
    def __init__(self) -> None:
        self._q: queue.Queue[str | None] = queue.Queue()

    def send(self, obj: Dict[str, Any]) -> None:
        self._q.put(json.dumps(obj) + "\n")

    def close(self) -> None:
        self._q.put(None)

    def __iter__(self):
        while True:
            item = self._q.get()
            if item is None:
                return
            yield item


class _QueueStdout:
    def __init__(self) -> None:
        self._q: queue.Queue[Dict[str, Any]] = queue.Queue()
        self.all_messages: List[Dict[str, Any]] = []
        self._buf = ""

    def write(self, data: str) -> int:
        self._buf += data
        while "\n" in self._buf:
            line, self._buf = self._buf.split("\n", 1)
            line = line.strip()
            if line:
                msg = json.loads(line)
                self.all_messages.append(msg)
                self._q.put(msg)
        return len(data)

    def flush(self) -> None:
        return

    def recv(self, timeout: float = 3.0) -> Dict[str, Any]:
        return self._q.get(timeout=timeout)


class TestMcpStdioConcurrencyAndCancellation(unittest.TestCase):
    def test_stdio_concurrent_dispatch_and_notification_cancel(self) -> None:
        cfg = {
            "socket_path": "/nonexistent/test.sock",
            "timeout_seconds": 30,
        }
        call1_started = threading.Event()
        call1_release = threading.Event()

        def fake_requester(_sock: str, payload: Dict[str, Any], _timeout: float) -> Dict[str, Any]:
            reason = (payload.get("params") or {}).get("reason", "")
            if reason == "slow":
                call1_started.set()
                call1_release.wait(timeout=5.0)
                return {"status": "approved", "summary": "slow-done"}
            return {"status": "approved", "summary": "fast-done"}

        stdin = _QueueStdin()
        stdout = _QueueStdout()
        srv = threading.Thread(
            target=run_mcp_stdio_server,
            kwargs={"config": cfg, "stdin": stdin, "stdout": stdout, "socket_requester": fake_requester},
            daemon=True,
        )
        srv.start()

        with patch.dict(os.environ, {"HA_OOB_BROKER_URL": "", "HA_OOB_ALLOWED_TOOLS": ""}, clear=False):
            # 1. Start slow tool call #1
            stdin.send(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "oob_confirm", "arguments": {"summary": "s1", "reason": "slow"}},
                }
            )
            self.assertTrue(call1_started.wait(timeout=2.0))

            # 2. While #1 is blocked, ping (#2) and fast tools/call (#3) must complete immediately
            stdin.send({"jsonrpc": "2.0", "id": 2, "method": "ping"})
            stdin.send(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "oob_confirm", "arguments": {"summary": "s3", "reason": "fast"}},
                }
            )
            r_a = stdout.recv(timeout=2.0)
            r_b = stdout.recv(timeout=2.0)
            self.assertEqual({r_a["id"], r_b["id"]}, {2, 3})

            # 3. Cancel #1, release it, and verify stale response for id=1 is suppressed
            stdin.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}})
            time.sleep(0.1)
            call1_release.set()
            time.sleep(0.2)
            stdin.close()
            srv.join(timeout=2.0)

        self.assertNotIn(1, [m.get("id") for m in stdout.all_messages])

    def test_stdio_http_broker_mode_sends_cancel_and_unblocks(self) -> None:
        tmp_dir = tempfile.TemporaryDirectory()
        token_file = os.path.join(tmp_dir.name, "sa.token")
        with open(token_file, "w", encoding="utf-8") as tf:
            tf.write("test-sa-jwt")

        cfg: Dict[str, Any] = {
            "ha_url": "https://homeassistant.example.com",
            "ha_trusted_ip": "192.0.2.10",
            "webhook_id": "b" * 32,
            "callback_host": "192.0.2.20",
            "callback_port": 30843,
            "tls_enabled": False,
            "hmac_key_path": os.path.join(tmp_dir.name, "hmac.key"),
            "audit_log_path": os.path.join(tmp_dir.name, "audit.log"),
            "enabled_modules": ["generic_confirm"],
            "strict_enabled_modules": True,
            "timeout_seconds": 900,
        }
        engine = GateEngine(cfg)
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_http_handler(engine))
        broker_url = f"http://127.0.0.1:{server.server_address[1]}"
        threading.Thread(target=server.serve_forever, daemon=True).start()

        caller = CallerInfo(
            uid=0,
            gid=0,
            pid=0,
            username="hermes-agent",
            is_root=False,
            source="http_k8s_token",
            k8s_identity="system:serviceaccount:hermes:hermes-agent",
        )
        submitted_evt = threading.Event()
        cleared_evt = threading.Event()
        webhooks: List[Dict[str, Any]] = []

        def _fake_wh(_c: Dict[str, Any], payload: Dict[str, Any]) -> bool:
            webhooks.append(payload)
            if payload.get("clear") is True:
                cleared_evt.set()
            else:
                submitted_evt.set()
            return True

        stdin = _QueueStdin()
        stdout = _QueueStdout()
        env = {
            "HA_OOB_BROKER_URL": broker_url,
            "HA_OOB_TOKEN_FILE": token_file,
            "HA_OOB_ALLOWED_TOOLS": "oob_confirm",
        }
        try:
            with patch.dict(os.environ, env, clear=False), patch(
                "ha_oob_gate.daemon.trigger_ha_webhook", side_effect=_fake_wh
            ), patch("ha_oob_gate.daemon.verify_k8s_bearer_token", return_value=(True, caller, "ok")):
                srv = threading.Thread(
                    target=run_mcp_stdio_server,
                    kwargs={"config": cfg, "stdin": stdin, "stdout": stdout},
                    daemon=True,
                )
                srv.start()

                stdin.send(
                    {
                        "jsonrpc": "2.0",
                        "id": 10,
                        "method": "tools/call",
                        "params": {"name": "oob_confirm", "arguments": {"summary": "Deploy", "reason": "Cancel test"}},
                    }
                )
                self.assertTrue(submitted_evt.wait(timeout=3.0))

                # Ensure ping completes while request #10 is pending on the broker
                stdin.send({"jsonrpc": "2.0", "id": 11, "method": "ping"})
                ping_resp = stdout.recv(timeout=2.0)
                self.assertEqual(ping_resp["id"], 11)

                # Cancel #10 -> must send POST /v1/cancel and trigger clear webhook promptly
                stdin.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 10}})
                self.assertTrue(cleared_evt.wait(timeout=3.0), "Broker did not receive POST /v1/cancel")
                time.sleep(0.2)
                stdin.close()
                srv.join(timeout=3.0)

            self.assertNotIn(10, [m.get("id") for m in stdout.all_messages])
            self.assertEqual(engine.active_requests, {})
        finally:
            server.shutdown()
            server.server_close()
            tmp_dir.cleanup()


class TestAutoApproveHttp200(unittest.TestCase):
    def test_auto_approved_github_token_returns_http_200_and_mcp_ok(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            key_path = os.path.join(tmp_dir, "app.pem")
            with open(key_path, "w", encoding="utf-8") as kf:
                kf.write("FAKE_PEM")
            token_file = os.path.join(tmp_dir, "sa.token")
            with open(token_file, "w", encoding="utf-8") as tf:
                tf.write("test-sa-jwt")

            cfg: Dict[str, Any] = {
                "ha_url": "https://homeassistant.example.com",
                "ha_trusted_ip": "192.0.2.10",
                "webhook_id": "c" * 32,
                "callback_host": "192.0.2.20",
                "callback_port": 30843,
                "tls_enabled": False,
                "hmac_key_path": os.path.join(tmp_dir, "hmac.key"),
                "audit_log_path": os.path.join(tmp_dir, "audit.log"),
                "enabled_modules": ["github_token"],
                "strict_enabled_modules": True,
                "module_config": {
                    "github_token": {
                        "allowed_owners": ["example-org"],
                        "app_id": "12345",
                        "installation_id": "999",
                        "private_key_path": key_path,
                    }
                },
            }
            engine = GateEngine(cfg)
            server = ThreadingHTTPServer(("127.0.0.1", 0), make_http_handler(engine))
            broker_url = f"http://127.0.0.1:{server.server_address[1]}"
            threading.Thread(target=server.serve_forever, daemon=True).start()

            caller = CallerInfo(
                uid=0,
                gid=0,
                pid=0,
                username="hermes-agent",
                is_root=False,
                source="http_k8s_token",
                k8s_identity="system:serviceaccount:hermes:hermes-agent",
            )

            def fake_api(url: str, token: str, method: str = "GET", payload: Any = None):
                if url.endswith("/access_tokens") and method == "POST":
                    return 201, {"token": "ghs_auto_200_ok", "expires_at": "2026-12-20T22:00:00Z"}
                if url.endswith("/topics"):
                    return 200, {"names": ["oob-write"]}
                if url.endswith("/properties/values"):
                    return 200, []
                return 204, {}

            try:
                with patch("ha_oob_gate.daemon.verify_k8s_bearer_token", return_value=(True, caller, "ok")), patch(
                    "ha_oob_gate.modules.github_token.create_github_app_jwt", return_value="fake.jwt"
                ), patch("ha_oob_gate.modules.github_token._github_api_request", side_effect=fake_api):
                    # 1. Direct POST /v1/request returns HTTP 200 (not 400!)
                    req = urllib.request.Request(
                        f"{broker_url}/v1/request",
                        data=json.dumps(
                            {
                                "module": "github_token",
                                "params": {"repo": "example-org/app", "permission": "write", "reason": "push"},
                            }
                        ).encode("utf-8"),
                        headers={"Authorization": "Bearer test-sa-jwt", "Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=5.0) as resp:
                        self.assertEqual(resp.status, 200)
                        body = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(body["status"], "approved")
                    self.assertTrue(body["auto_approved"])
                    self.assertEqual(body["token"], "ghs_auto_200_ok")

                    # 2. MCP dispatch over HA_OOB_BROKER_URL sees isError=False and returns token
                    env = {
                        "HA_OOB_BROKER_URL": broker_url,
                        "HA_OOB_TOKEN_FILE": token_file,
                        "HA_OOB_ALLOWED_TOOLS": "oob_github_token",
                    }
                    with patch.dict(os.environ, env, clear=False):
                        mcp_res = dispatch_mcp_tool_call(
                            "oob_github_token",
                            {"repo": "example-org/app", "permission": "write", "reason": "push via mcp"},
                            cfg,
                        )
                    self.assertFalse(mcp_res["isError"])
                    parsed = json.loads(mcp_res["content"][0]["text"])
                    self.assertEqual(parsed["status"], "approved")
                    self.assertTrue(parsed["auto_approved"])
                    self.assertEqual(parsed["token"], "ghs_auto_200_ok")
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
