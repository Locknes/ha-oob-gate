"""
mcp_server.py - Native Zero-Dependency JSON-RPC 2.0 MCP Server (stdio) for ha_oob_gate.

Allows any MCP-compatible AI coding assistant (Claude Code, Cursor, Windsurf,
Cline, Roo Code, OpenCode, Codex, Antigravity) to invoke Out-of-Band (OOB)
elevation tools (`oob_sudo_batch`, `oob_k8s_token`, `oob_github_token`,
`oob_github_create_repo`, `oob_github_set_tier`, `oob_ha_api`, `oob_ha_api_call`,
`oob_secret_checkout`, `oob_confirm`, `oob_self_update`, `oob_revoke`) natively
over stdio without parsing CLI flags.
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import __version__
from .daemon import load_config


MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "oob_sudo_batch",
        "description": (
            "Execute a SHA-256-pinned bash script snapshot as root (UID 0) after human mobile approval, "
            "with mount-namespace and systemd self-tamper / mutable-path guardrails."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "script": {"type": "string", "description": "Multi-line bash script commands to execute as root"},
                "reason": {"type": "string", "description": "Human-readable reason displayed on mobile notification"},
                "cwd": {"type": "string", "description": "Optional working directory (defaults to current working directory)"},
            },
            "required": ["script", "reason"],
        },
    },
    {
        "name": "oob_k8s_token",
        "description": "Request a 30-minute namespace-scoped Kubernetes JWT gated by Home Assistant mobile approval.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "role": {
                    "type": "string",
                    "enum": ["view", "jit-workload-operator", "jit-storage-operator", "jit-fleet-reconciler"],
                    "default": "jit-workload-operator",
                },
                "namespaces": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Target Kubernetes namespaces (defaults to ['fleet-local'] for jit-fleet-reconciler, otherwise ['default'])",
                },
                "allow_pvcs": {
                    "type": "array",
                    "items": {"type": "string"},
                    "default": [],
                    "description": "Optional exact PVC claimName(s) to authorize for CEL-guarded Pod/Deployment mounts",
                },
                "reason": {"type": "string", "description": "Reason for Kubernetes elevation"},
            },
            "required": ["namespaces", "reason"],
        },
    },
    {
        "name": "oob_github_token",
        "description": (
            "Request a tag-evaluated single-repo GitHub App token (`read` or `write`) or root vault PAT. "
            "Use permission='write' for git push / creating or merging PRs ('read' is clone/fetch only), and "
            "set workflows=true when creating or modifying .github/workflows/*. NEVER write the token to "
            ".git-credentials or .git/config; pass it via HTTP x-access-token extraheader (or hermes-gh). "
            "Always call oob_revoke immediately when finished."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string", "description": "Target repository in exact 'owner/repo' format (e.g. 'example-org/my-app')"},
                "permission": {"type": "string", "enum": ["read", "write"], "default": "write", "description": "'write' for push/PR/merge; 'read' for clone/fetch only"},
                "workflows": {
                    "type": "boolean",
                    "default": False,
                    "description": "Also request 'workflows: write' permission for .github/workflows/* (requires permission='write'; always triggers OOB phone approval)",
                },
                "reason": {"type": "string", "description": "Reason for GitHub repository access"},
            },
            "required": ["repo", "reason"],
        },
    },
    {
        "name": "oob_github_create_repo",
        "description": (
            "Create a new GitHub repository in exact 'owner/repo' format (e.g. 'example-org/my-app') gated by "
            "Home Assistant mobile approval, automatically applying an initial OOB policy topic ('oob-oob' by "
            "default) with zero admin token exposure. For new app repos with CI workflows, pass oob_tier='write', "
            "mint_token=true, and workflows=true in a single request. Always call oob_revoke immediately when finished."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string", "description": "New repository name in exact 'owner/repo' format (e.g. 'example-org/my-app')"},
                "visibility": {"type": "string", "enum": ["private", "public"], "default": "private"},
                "description": {"type": "string", "description": "Optional repository description"},
                "oob_tier": {"type": "string", "enum": ["oob", "read", "deny", "write"], "default": "oob", "description": "Use 'write' for standalone app repos; 'oob' keeps every write phone-approved"},
                "topics": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional additional GitHub repository topics (excluding reserved oob-*/agy-* tags)",
                },
                "mint_token": {
                    "type": "boolean",
                    "default": False,
                    "description": "Also mint a 1-hour single-repo GitHub App push token upon creation",
                },
                "workflows": {
                    "type": "boolean",
                    "default": False,
                    "description": "With mint_token=true, also include 'workflows: write' on the minted push token for .github/workflows/*",
                },
                "reason": {"type": "string", "description": "Reason for creating this repository"},
            },
            "required": ["repo", "reason"],
        },
    },
    {
        "name": "oob_github_set_tier",
        "description": (
            "Promote or tighten an existing GitHub repository's `oob-<tier>` topic (`oob`, `read`, `write`, `deny`) "
            "gated strictly by Home Assistant mobile approval, while preserving non-policy topics and blocking "
            "Tier-0 protected or `oob-deny` repos."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string", "description": "Target repository in 'owner/repo' format"},
                "oob_tier": {"type": "string", "enum": ["oob", "read", "write", "deny"]},
                "tier": {"type": "string", "enum": ["oob", "read", "write", "deny"], "description": "Alias for oob_tier"},
                "reason": {"type": "string", "description": "Reason for changing this repository's OOB tier"},
            },
            "required": ["repo", "reason"],
        },
    },
    {
        "name": "oob_ha_api",
        "description": (
            "Request a filtered Home Assistant REST API proxy call (`mode='single'`) or 15-minute proxy lease "
            "(`mode='lease'`, followed by `oob_ha_api_call`) with zero raw token exposure."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["lease", "single"], "default": "single"},
                "scope": {"type": "string", "enum": ["read", "admin"], "default": "read"},
                "domains": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Allowed service domains when scope='admin' (e.g. ['light', 'switch'])",
                },
                "method": {"type": "string", "enum": ["GET", "POST", "DELETE"], "default": "GET"},
                "path": {
                    "type": "string",
                    "description": "Home Assistant API path (required when mode='single', optional when mode='lease')",
                },
                "body": {"type": "object", "description": "Optional JSON request body for POST/DELETE calls"},
                "reason": {"type": "string", "description": "Reason for Home Assistant API access"},
            },
            "required": ["reason"],
        },
    },
    {
        "name": "oob_ha_api_call",
        "description": (
            "Execute a subsequent filtered Home Assistant REST API call against an active `oob_ha_api` lease "
            "(`mode='lease'`) without sending another mobile approval prompt."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "request_id": {"type": "string", "description": "Active `oob_ha_api` lease request_id"},
                "caller_nonce": {"type": "string", "description": "Caller nonce returned when the lease was granted"},
                "method": {"type": "string", "enum": ["GET", "POST", "DELETE"], "default": "GET"},
                "path": {"type": "string", "description": "Home Assistant API path (e.g. '/api/states')"},
                "body": {"type": "object", "description": "Optional JSON request body for POST/DELETE calls"},
            },
            "required": ["request_id", "caller_nonce", "path"],
        },
    },
    {
        "name": "oob_secret_checkout",
        "description": "Request one-time checkout of a named secret from the root vault (`/etc/ha-sudo/vault.json`).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "key": {"type": "string", "description": "Secret key name in vault"},
                "reason": {"type": "string", "description": "Reason for checking out this secret"},
            },
            "required": ["key", "reason"],
        },
    },
    {
        "name": "oob_confirm",
        "description": "Request a generic Yes/No human-in-the-loop mobile approval receipt before a high-impact action.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "summary": {"type": "string", "description": "Action summary displayed on the phone"},
                "reason": {"type": "string", "description": "Why this action is needed"},
            },
            "required": ["summary", "reason"],
        },
    },
    {
        "name": "oob_self_update",
        "description": (
            "Request a CI-verified self-update of the Tier-0 ha-oob-gate daemon straight from GitHub main, "
            "dispatched on the dedicated 'OOB GATE UPDATE: <hostname>' notification channel with automatic rollback."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "reason": {"type": "string", "description": "Why the OOB Gate daemon update is needed"},
            },
            "required": ["reason"],
        },
    },
    {
        "name": "oob_revoke",
        "description": "Immediately revoke an active lease by `request_id` and `caller_nonce`. Always call right after finishing with any minted token lease.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "request_id": {"type": "string", "description": "Active lease request_id"},
                "caller_nonce": {"type": "string", "description": "Caller nonce returned when the lease was granted"},
            },
            "required": ["request_id", "caller_nonce"],
        },
    },
]


DEFAULT_SA_TOKEN_FILE = "/var/run/secrets/kubernetes.io/serviceaccount/token"
TERMINAL_REQUEST_STATUSES = frozenset({"approved", "denied", "error", "timeout", "cancelled"})


def _resolve_allowed_tools(config: Optional[Dict[str, Any]] = None) -> Optional[set[str]]:
    """
    Resolve optional MCP tool allowlist from `HA_OOB_ALLOWED_TOOLS` (env takes precedence)
    or `config["allowed_tools"]`. Returns `None` when unset/empty; otherwise returns the
    allowed tool names (failing closed if configured with only separators/whitespace).
    """
    raw_env = os.environ.get("HA_OOB_ALLOWED_TOOLS", "")
    if raw_env.strip():
        return {t.strip() for t in raw_env.split(",") if t.strip()}
    if config is not None:
        raw_cfg = config.get("allowed_tools")
        if isinstance(raw_cfg, str) and raw_cfg.strip():
            return {t.strip() for t in raw_cfg.split(",") if t.strip()}
        if isinstance(raw_cfg, (list, tuple, set)):
            cleaned = {t.strip() for t in raw_cfg if isinstance(t, str) and t.strip()}
            if cleaned:
                return cleaned
    return None


def _build_http_ssl_context(broker_url: str, cacert_path: str = "") -> Optional[ssl.SSLContext]:
    """Build a verifying TLSv1.2+ SSLContext for HTTPS broker calls (never disables verification)."""
    if not broker_url.startswith("https://"):
        return None
    if cacert_path and os.path.isfile(cacert_path):
        ctx = ssl.create_default_context(cafile=cacert_path)
    else:
        ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _http_json_request(
    url: str,
    timeout: float,
    ssl_ctx: Optional[ssl.SSLContext],
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    payload: Optional[Dict[str, Any]] = None,
) -> Tuple[int, Dict[str, Any]]:
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx) as resp:
            raw = resp.read().decode("utf-8")
            parsed = json.loads(raw) if raw else {}
            if not isinstance(parsed, dict):
                return resp.status, {"status": "error", "message": "Broker returned non-object JSON response"}
            return resp.status, parsed
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw else {}
            if not isinstance(parsed, dict):
                parsed = {"message": raw}
        except Exception:
            parsed = {"message": raw or str(e.reason)}
        return e.code, parsed


def _normalize_http_error(code: int, data: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(data)
    if out.get("status") in (None, "", "approved"):
        out["status"] = "error"
    out.setdefault("code", code)
    if "message" not in out:
        out["message"] = str(out.get("error") or f"Broker returned HTTP {code}")
    return out


def _send_http_cancel_request(
    broker_url: str,
    req_id: str,
    caller_nonce: str,
    token_file: str = "",
    cacert_path: str = "",
) -> None:
    """Best-effort `POST /v1/cancel` to unblock pollers and clear stale HA notifications."""
    base_url = broker_url.strip().rstrip("/")
    if not base_url.startswith(("https://", "http://")) or not req_id or not caller_nonce:
        return
    eff_token_file = (
        token_file.strip()
        or os.environ.get("HA_OOB_TOKEN_FILE", DEFAULT_SA_TOKEN_FILE).strip()
    )
    try:
        with open(eff_token_file, "r", encoding="utf-8") as tf:
            bearer_token = tf.read().strip()
        if not bearer_token:
            return
        ssl_ctx = _build_http_ssl_context(base_url, cacert_path.strip())
        _http_json_request(
            f"{base_url}/v1/cancel",
            timeout=5.0,
            ssl_ctx=ssl_ctx,
            method="POST",
            headers={
                "Authorization": f"Bearer {bearer_token}",
                "Content-Type": "application/json",
            },
            payload={"request_id": req_id, "caller_nonce": caller_nonce},
        )
    except Exception:
        # Older brokers (e.g. v5.7.0) return 404 or may be unreachable; degrade gracefully.
        return


def send_http_broker_request(
    broker_url: str,
    payload: Dict[str, Any],
    timeout: float,
    token_file: str = "",
    cacert_path: str = "",
    cancel_event: Optional[threading.Event] = None,
    on_pending_request: Optional[Callable[[str, str], None]] = None,
) -> Dict[str, Any]:
    """
    Dispatch an MCP broker request over HTTP/HTTPS using only stdlib (`urllib.request` + `ssl`).
    Authenticates POST calls with a Kubernetes ServiceAccount Bearer token and polls
    `/v1/requests/<id>` until a terminal status or `timeout` deadline.
    """
    base_url = broker_url.strip().rstrip("/")
    if not base_url.startswith(("https://", "http://")):
        return {"status": "error", "code": 400, "message": "broker_url must start with https:// or http://"}

    eff_token_file = (
        token_file.strip()
        or os.environ.get("HA_OOB_TOKEN_FILE", DEFAULT_SA_TOKEN_FILE).strip()
    )
    try:
        with open(eff_token_file, "r", encoding="utf-8") as tf:
            bearer_token = tf.read().strip()
    except OSError as e:
        return {"status": "error", "code": 401, "message": f"Unable to read bearer token file '{eff_token_file}': {e}"}
    if not bearer_token:
        return {"status": "error", "code": 401, "message": f"Bearer token file '{eff_token_file}' is empty"}

    ssl_ctx = _build_http_ssl_context(base_url, cacert_path.strip())
    auth_headers = {
        "Authorization": f"Bearer {bearer_token}",
        "Content-Type": "application/json",
    }
    action = str(payload.get("action", ""))
    eff_timeout = max(1.0, float(timeout))

    if action == "revoke":
        code, data = _http_json_request(
            f"{base_url}/v1/revoke",
            timeout=min(eff_timeout, 30.0),
            ssl_ctx=ssl_ctx,
            method="POST",
            headers=auth_headers,
            payload={
                "request_id": str(payload.get("request_id", "")),
                "caller_nonce": str(payload.get("caller_nonce", "")),
            },
        )
        return data if 200 <= code < 300 else _normalize_http_error(code, data)

    if action == "ha_proxy_call":
        code, data = _http_json_request(
            f"{base_url}/v1/ha-proxy",
            timeout=min(eff_timeout, 30.0),
            ssl_ctx=ssl_ctx,
            method="POST",
            headers=auth_headers,
            payload={
                "request_id": str(payload.get("request_id", "")),
                "caller_nonce": str(payload.get("caller_nonce", "")),
                "method": str(payload.get("method", "GET")),
                "path": str(payload.get("path", "")),
                "body": payload.get("body"),
            },
        )
        return data if 200 <= code < 300 else _normalize_http_error(code, data)

    if action != "module_request":
        return {"status": "error", "code": 400, "message": f"Unsupported HTTP broker action '{action}'"}

    if cancel_event is not None and cancel_event.is_set():
        return {"status": "cancelled", "message": "Request cancelled by client"}

    deadline = time.monotonic() + max(0.0, float(timeout))
    code, init_data = _http_json_request(
        f"{base_url}/v1/request",
        timeout=min(eff_timeout, 30.0),
        ssl_ctx=ssl_ctx,
        method="POST",
        headers=auth_headers,
        payload={
            "module": str(payload.get("module", "")),
            "params": payload.get("params") if isinstance(payload.get("params"), dict) else {},
        },
    )
    if not (200 <= code < 300):
        return _normalize_http_error(code, init_data)
    if code != 202 or init_data.get("status") != "pending":
        return init_data

    req_id = str(init_data.get("request_id", ""))
    caller_nonce = str(init_data.get("caller_nonce", ""))
    if not req_id or not caller_nonce:
        return {"status": "error", "code": 502, "message": "Broker returned 202 without request_id or caller_nonce"}

    if on_pending_request is not None:
        on_pending_request(req_id, caller_nonce)

    if cancel_event is not None and cancel_event.is_set():
        _send_http_cancel_request(base_url, req_id, caller_nonce, eff_token_file, cacert_path)
        return {
            "status": "cancelled",
            "request_id": req_id,
            "caller_nonce": caller_nonce,
            "message": "Request cancelled by client",
        }

    quoted_req_id = urllib.parse.quote(req_id, safe="")
    quoted_nonce = urllib.parse.quote(caller_nonce, safe="")
    poll_url = f"{base_url}/v1/requests/{quoted_req_id}?caller_nonce={quoted_nonce}&wait=20"

    while time.monotonic() < deadline:
        if cancel_event is not None and cancel_event.is_set():
            _send_http_cancel_request(base_url, req_id, caller_nonce, eff_token_file, cacert_path)
            return {
                "status": "cancelled",
                "request_id": req_id,
                "caller_nonce": caller_nonce,
                "message": "Request cancelled by client",
            }
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            poll_code, pdata = _http_json_request(
                poll_url,
                timeout=max(2.0, min(25.0, remaining + 5.0)),
                ssl_ctx=ssl_ctx,
                method="GET",
            )
        except (TimeoutError, socket.timeout):
            if cancel_event is not None and cancel_event.is_set():
                _send_http_cancel_request(base_url, req_id, caller_nonce, eff_token_file, cacert_path)
                return {
                    "status": "cancelled",
                    "request_id": req_id,
                    "caller_nonce": caller_nonce,
                    "message": "Request cancelled by client",
                }
            if time.monotonic() < deadline:
                continue
            break
        except urllib.error.URLError as e:
            if cancel_event is not None and cancel_event.is_set():
                _send_http_cancel_request(base_url, req_id, caller_nonce, eff_token_file, cacert_path)
                return {
                    "status": "cancelled",
                    "request_id": req_id,
                    "caller_nonce": caller_nonce,
                    "message": "Request cancelled by client",
                }
            if isinstance(e.reason, (TimeoutError, socket.timeout)) and time.monotonic() < deadline:
                continue
            raise

        if cancel_event is not None and cancel_event.is_set():
            _send_http_cancel_request(base_url, req_id, caller_nonce, eff_token_file, cacert_path)
            return {
                "status": "cancelled",
                "request_id": req_id,
                "caller_nonce": caller_nonce,
                "message": "Request cancelled by client",
            }

        if not (200 <= poll_code < 300):
            err_data = _normalize_http_error(poll_code, pdata)
            if not err_data.get("request_id"):
                err_data["request_id"] = req_id
            if not err_data.get("caller_nonce"):
                err_data["caller_nonce"] = caller_nonce
            return err_data

        if not pdata.get("request_id"):
            pdata["request_id"] = req_id
        if not pdata.get("caller_nonce"):
            pdata["caller_nonce"] = caller_nonce

        status = str(pdata.get("status", ""))
        if status in TERMINAL_REQUEST_STATUSES:
            return pdata
        if status in ("pending", "processing"):
            continue
        return {
            "status": "error",
            "code": 502,
            "request_id": req_id,
            "caller_nonce": caller_nonce,
            "message": f"Unexpected broker poll status '{status}'",
        }

    return {
        "status": "timeout",
        "request_id": req_id,
        "caller_nonce": caller_nonce,
        "message": "Timed out waiting for approval",
    }


def dispatch_mcp_tool_call(
    tool_name: str,
    arguments: Dict[str, Any],
    config: Dict[str, Any],
    socket_requester: Optional[Callable[[str, Dict[str, Any], float], Dict[str, Any]]] = None,
    cancel_event: Optional[threading.Event] = None,
    on_pending_request: Optional[Callable[[str, str], None]] = None,
) -> Dict[str, Any]:
    """Dispatch an MCP `tools/call` invocation over the local Unix socket or remote HTTPS broker."""
    allowed_tools = _resolve_allowed_tools(config)
    if allowed_tools is not None and tool_name not in allowed_tools:
        return {
            "content": [{"type": "text", "text": f"Tool '{tool_name}' is not permitted by allowed-tools policy"}],
            "isError": True,
        }

    broker_url = (os.environ.get("HA_OOB_BROKER_URL", "") or str(config.get("broker_url", "") or "")).strip()
    use_http = socket_requester is None and bool(broker_url)
    is_default_requester = socket_requester is None and not use_http
    if use_http:
        token_file = os.environ.get("HA_OOB_TOKEN_FILE", "").strip()
        cacert_path = (
            os.environ.get("HA_OOB_CACERT", "").strip()
            or str(config.get("tls_cert_path", "") or "").strip()
        )
        socket_requester = lambda _target, payload, req_timeout: send_http_broker_request(
            broker_url,
            payload,
            req_timeout,
            token_file=token_file,
            cacert_path=cacert_path,
            cancel_event=cancel_event,
            on_pending_request=on_pending_request,
        )
    elif socket_requester is None:
        from .cli import send_unix_socket_request

        socket_requester = send_unix_socket_request

    sock_path = config.get("socket_path", "/run/ha-sudo/daemon.sock")
    timeout = float(config.get("timeout_seconds", 900)) + 30.0

    if tool_name == "oob_revoke":
        resp = socket_requester(
            sock_path,
            {
                "action": "revoke",
                "request_id": str(arguments.get("request_id", "")),
                "caller_nonce": str(arguments.get("caller_nonce", "")),
            },
            15.0,
        )
        is_err = resp.get("status") not in ("revoked", "ok")
        return {
            "content": [{"type": "text", "text": json.dumps(resp, indent=2)}],
            "isError": is_err,
        }

    if tool_name == "oob_ha_api_call":
        path = str(arguments.get("path", "")).strip()
        if not path:
            return {
                "content": [{"type": "text", "text": "Parameter 'path' is required for oob_ha_api_call"}],
                "isError": True,
            }
        resp = socket_requester(
            sock_path,
            {
                "action": "ha_proxy_call",
                "request_id": str(arguments.get("request_id", "")),
                "caller_nonce": str(arguments.get("caller_nonce", "")),
                "method": str(arguments.get("method", "GET")),
                "path": path,
                "body": arguments.get("body"),
            },
            30.0,
        )
        is_err = resp.get("status") != "ok"
        return {
            "content": [{"type": "text", "text": json.dumps(resp, indent=2)}],
            "isError": is_err,
        }

    if tool_name == "oob_ha_api":
        mode = str(arguments.get("mode", "single")).lower()
        path = str(arguments.get("path", "")).strip()
        if mode == "single" and not path:
            return {
                "content": [{"type": "text", "text": "Parameter 'path' is required when mode='single'"}],
                "isError": True,
            }

    tier_params = {
        "repo": arguments.get("repo", ""),
        "oob_tier": arguments.get("oob_tier") or arguments.get("tier") or "",
        "reason": arguments.get("reason", ""),
    }

    k8s_role = arguments.get("role", "jit-workload-operator")
    k8s_namespaces = (
        arguments["namespaces"]
        if "namespaces" in arguments and arguments["namespaces"] is not None
        else (["fleet-local"] if k8s_role == "jit-fleet-reconciler" else ["default"])
    )

    module_map = {
        "oob_sudo_batch": (
            "sudo_batch",
            {
                "script_content": arguments.get("script", ""),
                "reason": arguments.get("reason", ""),
                "cwd": arguments.get("cwd") or os.getcwd(),
            },
        ),
        "oob_k8s_token": (
            "k8s_token",
            {
                "role": k8s_role,
                "namespaces": k8s_namespaces,
                "allow_pvcs": arguments.get("allow_pvcs", []),
                "reason": arguments.get("reason", ""),
            },
        ),
        "oob_github_token": (
            "github_token",
            {
                "repo": arguments.get("repo", ""),
                "permission": arguments.get("permission", "write"),
                "workflows": bool(arguments.get("workflows", False)),
                "reason": arguments.get("reason", ""),
            },
        ),
        "oob_github_create_repo": (
            "github_repo_create",
            {
                "repo": arguments.get("repo", ""),
                "visibility": arguments.get("visibility", "private"),
                "description": arguments.get("description", ""),
                "oob_tier": arguments.get("oob_tier", "oob"),
                "topics": arguments.get("topics", []),
                "mint_token": bool(arguments.get("mint_token", False)),
                "workflows": bool(arguments.get("workflows", False)),
                "reason": arguments.get("reason", ""),
            },
        ),
        "oob_github_set_tier": ("github_repo_tier", tier_params),
        "oob_github_repo_tier": ("github_repo_tier", tier_params),
        "oob_ha_api": (
            "ha_api",
            {
                "mode": arguments.get("mode", "single"),
                "scope": arguments.get("scope", "read"),
                "domains": arguments.get("domains", []),
                "method": arguments.get("method", "GET"),
                "path": arguments.get("path", ""),
                "body": arguments.get("body"),
                "reason": arguments.get("reason", ""),
            },
        ),
        "oob_secret_checkout": (
            "secret_checkout",
            {
                "key": arguments.get("key", ""),
                "reason": arguments.get("reason", ""),
            },
        ),
        "oob_confirm": (
            "generic_confirm",
            {
                "summary": arguments.get("summary", ""),
                "reason": arguments.get("reason", ""),
            },
        ),
        "oob_self_update": (
            "self_update",
            {
                "reason": arguments.get("reason", ""),
            },
        ),
    }

    if tool_name not in module_map:
        return {
            "content": [{"type": "text", "text": f"Unknown tool '{tool_name}'"}],
            "isError": True,
        }

    mod_name, params = module_map[tool_name]
    resp = socket_requester(
        sock_path,
        {
            "action": "module_request",
            "module": mod_name,
            "params": params,
        },
        timeout,
    )
    if (
        tool_name == "oob_self_update"
        and is_default_requester
        and resp.get("status") == "approved"
        and resp.get("restarting")
        and resp.get("target_commit")
    ):
        from .cli import wait_for_restarted_daemon_commit

        ok_restart, seen_sha = wait_for_restarted_daemon_commit(sock_path, str(resp["target_commit"]))
        resp["verified_after_restart"] = ok_restart
        resp["active_commit"] = seen_sha
        if not ok_restart:
            resp["status"] = "error"
            resp["message"] = (
                f"Post-update health check did not reach {resp['target_commit'][:10]} "
                f"(active: {seen_sha[:10] or 'unknown'})"
            )
    is_err = resp.get("status") != "approved"
    return {
        "content": [{"type": "text", "text": json.dumps(resp, indent=2)}],
        "isError": is_err,
    }


def handle_mcp_jsonrpc_message(
    msg: Dict[str, Any],
    config: Dict[str, Any],
    socket_requester: Optional[Callable[[str, Dict[str, Any], float], Dict[str, Any]]] = None,
    cancel_event: Optional[threading.Event] = None,
    on_pending_request: Optional[Callable[[str, str], None]] = None,
) -> Optional[Dict[str, Any]]:
    """Process a single JSON-RPC 2.0 MCP message and return the response dict (or None for notifications)."""
    method = msg.get("method", "")
    msg_id = msg.get("id")

    if msg_id is None:
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "ha-oob-gate", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        allowed_tools = _resolve_allowed_tools(config)
        tools = (
            [t for t in MCP_TOOLS if t["name"] in allowed_tools]
            if allowed_tools is not None
            else MCP_TOOLS
        )
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {"tools": tools},
        }

    if method == "tools/call":
        params = msg.get("params") or {}
        tool_name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        try:
            call_res = dispatch_mcp_tool_call(
                tool_name,
                arguments,
                config,
                socket_requester=socket_requester,
                cancel_event=cancel_event,
                on_pending_request=on_pending_request,
            )
            return {"jsonrpc": "2.0", "id": msg_id, "result": call_res}
        except Exception as e:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error communicating with ha-oob-gate daemon: {e}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


handle_mcp_request = handle_mcp_jsonrpc_message


def run_mcp_stdio_server(
    config: Optional[Dict[str, Any]] = None,
    stdin: Any = None,
    stdout: Any = None,
    socket_requester: Optional[Callable[[str, Dict[str, Any], float], Dict[str, Any]]] = None,
) -> None:
    """Run the line-delimited JSON-RPC 2.0 MCP stdio server with concurrent `tools/call` dispatch."""
    cfg = config or load_config()
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    write_lock = threading.Lock()
    inflight_lock = threading.Lock()
    inflight: Dict[Any, Dict[str, Any]] = {}
    worker_sem = threading.BoundedSemaphore(16)

    def _write_json(resp: Dict[str, Any]) -> None:
        with write_lock:
            out_stream.write(json.dumps(resp) + "\n")
            out_stream.flush()

    def _fire_cancel_async(entry: Dict[str, Any]) -> None:
        with inflight_lock:
            req_id = str(entry.get("req_id", ""))
            caller_nonce = str(entry.get("caller_nonce", ""))
            if not req_id or not caller_nonce or entry.get("cancel_sent"):
                return
            entry["cancel_sent"] = True
        broker_url = (os.environ.get("HA_OOB_BROKER_URL", "") or str(cfg.get("broker_url", "") or "")).strip()
        if socket_requester is not None or not broker_url:
            return
        token_file = os.environ.get("HA_OOB_TOKEN_FILE", "").strip()
        cacert_path = (
            os.environ.get("HA_OOB_CACERT", "").strip()
            or str(cfg.get("tls_cert_path", "") or "").strip()
        )
        threading.Thread(
            target=_send_http_cancel_request,
            args=(broker_url, req_id, caller_nonce, token_file, cacert_path),
            daemon=True,
        ).start()

    try:
        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(msg, dict):
                continue

            method = msg.get("method", "")
            msg_id = msg.get("id")

            if method == "notifications/cancelled":
                params = msg.get("params") or {}
                if isinstance(params, dict):
                    cancel_id = params.get("requestId")
                    try:
                        with inflight_lock:
                            entry = inflight.get(cancel_id)
                    except TypeError:
                        entry = None
                    if entry is not None:
                        entry["cancel_event"].set()
                        _fire_cancel_async(entry)
                continue

            if method == "tools/call" and msg_id is not None:
                if not worker_sem.acquire(blocking=False):
                    _write_json(
                        {
                            "jsonrpc": "2.0",
                            "id": msg_id,
                            "result": {
                                "content": [{"type": "text", "text": "Too many concurrent MCP tool calls"}],
                                "isError": True,
                            },
                        }
                    )
                    continue

                cancel_event = threading.Event()
                entry: Dict[str, Any] = {
                    "cancel_event": cancel_event,
                    "req_id": "",
                    "caller_nonce": "",
                    "cancel_sent": False,
                }
                try:
                    with inflight_lock:
                        inflight[msg_id] = entry
                    track_id = True
                except TypeError:
                    track_id = False

                def _on_pending(req_id: str, caller_nonce: str, _entry: Dict[str, Any] = entry) -> None:
                    with inflight_lock:
                        _entry["req_id"] = req_id
                        _entry["caller_nonce"] = caller_nonce
                        already_cancelled = _entry["cancel_event"].is_set()
                    if already_cancelled:
                        _fire_cancel_async(_entry)

                def _worker(
                    _msg: Dict[str, Any] = msg,
                    _msg_id: Any = msg_id,
                    _entry: Dict[str, Any] = entry,
                    _track_id: bool = track_id,
                ) -> None:
                    try:
                        resp = handle_mcp_jsonrpc_message(
                            _msg,
                            cfg,
                            socket_requester=socket_requester,
                            cancel_event=_entry["cancel_event"],
                            on_pending_request=_on_pending,
                        )
                        if resp is not None and not _entry["cancel_event"].is_set():
                            _write_json(resp)
                    except Exception as exc:
                        if not _entry["cancel_event"].is_set():
                            _write_json(
                                {
                                    "jsonrpc": "2.0",
                                    "id": _msg_id,
                                    "result": {
                                        "content": [
                                            {"type": "text", "text": f"Error communicating with ha-oob-gate daemon: {exc}"}
                                        ],
                                        "isError": True,
                                    },
                                }
                            )
                    finally:
                        if _track_id:
                            with inflight_lock:
                                if inflight.get(_msg_id) is _entry:
                                    inflight.pop(_msg_id, None)
                        worker_sem.release()

                threading.Thread(target=_worker, daemon=True).start()
                continue

            resp = handle_mcp_jsonrpc_message(msg, cfg, socket_requester=socket_requester)
            if resp is not None:
                _write_json(resp)
    finally:
        with inflight_lock:
            remaining = list(inflight.values())
        for entry in remaining:
            entry["cancel_event"].set()
            _fire_cancel_async(entry)
