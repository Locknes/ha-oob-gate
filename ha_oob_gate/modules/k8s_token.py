"""
k8s_token.py - Kubernetes Ephemeral JIT ServiceAccount & Scoped RBAC Token Module.

When approved via Home Assistant push notification, creates an ephemeral
ServiceAccount (`jit-oob-<id>`), binds the requested role to target namespaces,
mints a short-lived `TokenRequest` JWT, and automatically deletes the
ServiceAccount + RoleBindings upon TTL expiry or `oob-auth revoke`.
"""

from __future__ import annotations

import datetime
import re
import time
import urllib.parse
from typing import Any, Dict, List, Tuple

from ..k8s_client import k8s_api_request
from ..sanitize import sanitize_text
from . import BaseGateModule, CallerInfo, NotificationSpec

DEFAULT_ALLOWED_ROLES = {
    "view",
    "jit-workload-operator",
    "jit-storage-operator",
    "jit-fleet-reconciler",
}

DEFAULT_PROTECTED_NAMESPACES = {
    "jit-system",
    "kube-system",
    "kube-public",
    "kube-node-lease",
    "cert-manager",
    "fleet-local",
    "cattle-system",
    "cattle-fleet-system",
    "cattle-fleet-local-system",
}


def _resolve_allowed_roles(config: Dict[str, Any]) -> set[str]:
    """
    Resolve allowed Kubernetes JIT roles from daemon configuration.
    Hosts configured before v5.6 with the standard 3-role allowlist automatically
    co-enable `jit-fleet-reconciler` unless explicitly opted out via
    `k8s_allow_fleet_reconciler: false`.
    """
    raw_roles = config.get("k8s_allowed_roles")
    if raw_roles is None:
        return set(DEFAULT_ALLOWED_ROLES)
    allowed = {str(r).strip() for r in raw_roles if str(r).strip()}
    if (
        {"jit-workload-operator", "jit-storage-operator"}.issubset(allowed)
        and config.get("k8s_allow_fleet_reconciler", True) is not False
    ):
        allowed.add("jit-fleet-reconciler")
    return allowed

# DNS-1123 label regex matching valid Kubernetes Namespace names (max 63 chars, no dots/slashes/query chars)
NAMESPACE_NAME_REGEX = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

# DNS-1123 subdomain regex matching valid Kubernetes PersistentVolumeClaim names
PVC_NAME_REGEX = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
MAX_ALLOWED_PVCS = 8
MAX_SA_NAME_LENGTH = 253


def _normalize_allow_pvcs(raw: Any) -> Tuple[bool, List[str], str]:
    """Validate and deduplicate optional `allow_pvcs` PVC claimName allowlist."""
    if raw is None or raw == []:
        return True, [], "ok"
    if not isinstance(raw, list):
        return False, [], "allow_pvcs must be a list of PersistentVolumeClaim names"
    cleaned: List[str] = []
    seen = set()
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            return False, [], "allow_pvcs entries must be non-empty strings"
        name = item.strip()
        if "--" in name:
            return (
                False,
                [],
                f"PVC claimName '{name}' cannot contain '--' (reserved delimiter for CEL guardrail pinning)",
            )
        if not PVC_NAME_REGEX.fullmatch(name) or len(name) > 200:
            return (
                False,
                [],
                f"Invalid PVC claimName '{name}': must be a valid lowercase DNS-1123 name without wildcards",
            )
        if name not in seen:
            seen.add(name)
            cleaned.append(name)
    if len(cleaned) > MAX_ALLOWED_PVCS:
        return False, [], f"At most {MAX_ALLOWED_PVCS} PVCs may be pinned in a single k8s_token grant"
    return True, cleaned, "ok"


def build_jit_sa_name(sa_prefix: str, short_id: str, allow_pvcs: List[str]) -> str:
    """
    Build the ephemeral ServiceAccount name in `jit-system`.
    When `allow_pvcs` is empty, preserves legacy `<prefix><short_id>` (zero PVC mounts permitted).
    When `allow_pvcs` is non-empty, encodes each exact claimName as `--pvc--<claimName>` terminated
    by `--end` so kube-apiserver CEL guardrails can verify exact claim membership without spoofing.
    """
    base = f"{sa_prefix}{short_id}"
    if not allow_pvcs:
        return base
    encoded = "".join(f"--pvc--{pvc}" for pvc in allow_pvcs)
    return f"{base}{encoded}--end"


class K8sTokenModule(BaseGateModule):
    name = "k8s_token"
    description = "Short-lived, namespace-scoped Kubernetes ServiceAccount JWT lease"
    default_ttl_seconds = 1800
    requires_root_caller = False

    def validate(self, params: Dict[str, Any], caller: CallerInfo, config: Dict[str, Any]) -> Tuple[bool, str]:
        role = str(params.get("role", "jit-workload-operator")).strip()
        namespaces = params.get("namespaces", ["default"])
        reason = str(params.get("reason", "")).strip()

        allowed_roles = _resolve_allowed_roles(config)
        protected_ns = set(config.get("k8s_protected_namespaces", DEFAULT_PROTECTED_NAMESPACES))
        fleet_ns = str(config.get("k8s_fleet_namespace", "fleet-local")).strip() or "fleet-local"

        if role not in allowed_roles:
            return False, f"Role '{role}' is not in allowed roles: {sorted(allowed_roles)}"
        if not isinstance(namespaces, list) or not namespaces:
            return False, "namespaces must be a non-empty list"

        cleaned_namespaces: List[str] = []
        for ns in namespaces:
            if not isinstance(ns, str) or not ns.strip():
                return False, "Invalid namespace entry"
            clean_ns = ns.strip()
            if clean_ns == "*" or "*" in clean_ns:
                return (
                    False,
                    "Wildcard namespace '*' is forbidden to prevent cluster-wide read exposure; specify explicit workload namespaces",
                )
            if not NAMESPACE_NAME_REGEX.fullmatch(clean_ns):
                return (
                    False,
                    f"Invalid namespace '{clean_ns}': must be a valid lowercase RFC 1123 DNS label ([a-z0-9-], max 63 chars)",
                )
            cleaned_namespaces.append(clean_ns)

        if not NAMESPACE_NAME_REGEX.fullmatch(fleet_ns):
            return False, f"Configured k8s_fleet_namespace '{fleet_ns}' is not a valid RFC 1123 DNS label"

        if role == "jit-fleet-reconciler":
            if fleet_ns.startswith(("kube-", "cattle-")) or fleet_ns in {
                "jit-system",
                "kube-system",
                "kube-public",
                "kube-node-lease",
                "cert-manager",
            }:
                return False, f"Configured k8s_fleet_namespace '{fleet_ns}' cannot be targeted"
            if cleaned_namespaces != [fleet_ns]:
                return False, f"Role 'jit-fleet-reconciler' may only target namespace '{fleet_ns}'"
        else:
            allowed_ns: set[str] | None = None
            if "k8s_allowed_namespaces" in config and config["k8s_allowed_namespaces"] is not None:
                raw_allowed_ns = config["k8s_allowed_namespaces"]
                if not isinstance(raw_allowed_ns, list):
                    return False, "k8s_allowed_namespaces must be a list of namespace names"
                allowed_ns = {ns.strip() for ns in raw_allowed_ns if isinstance(ns, str) and ns.strip()}
                if not allowed_ns:
                    return False, "k8s_allowed_namespaces is configured but empty (failing closed)"
            for clean_ns in cleaned_namespaces:
                if clean_ns == fleet_ns:
                    return (
                        False,
                        f"Namespace '{clean_ns}' is reserved for 'jit-fleet-reconciler' and cannot be targeted by '{role}'",
                    )
                if clean_ns in protected_ns or clean_ns.startswith(("kube-", "cattle-")):
                    return False, f"Namespace '{clean_ns}' is a protected control-plane namespace and cannot be targeted"
                if allowed_ns is not None and clean_ns not in allowed_ns:
                    return (
                        False,
                        f"Namespace '{clean_ns}' is not in k8s_allowed_namespaces: {sorted(allowed_ns)}",
                    )

        pvc_ok, allow_pvcs, pvc_err = _normalize_allow_pvcs(params.get("allow_pvcs"))
        if not pvc_ok:
            return False, pvc_err
        if allow_pvcs and role in ("view", "jit-fleet-reconciler"):
            return False, f"allow_pvcs cannot be combined with '{role}' role"
        if allow_pvcs:
            sa_prefix = str(config.get("k8s_jit_sa_prefix", "jit-oob-"))
            candidate_sa = build_jit_sa_name(sa_prefix, "0" * 12, allow_pvcs)
            if len(candidate_sa) > MAX_SA_NAME_LENGTH:
                return (
                    False,
                    f"Encoded ServiceAccount name for allow_pvcs exceeds Kubernetes {MAX_SA_NAME_LENGTH}-char limit",
                )

        if not reason:
            return False, "A human-readable --reason is required"
        if len(reason) > 300:
            return False, "reason exceeds maximum displayable length (300 chars)"

        params["role"] = role
        params["namespaces"] = list(cleaned_namespaces)
        params["allow_pvcs"] = list(allow_pvcs)
        return True, "ok"

    def format_notification(
        self,
        params: Dict[str, Any],
        caller: CallerInfo,
        verify_code: str,
        hostname: str,
        config: Dict[str, Any],
    ) -> NotificationSpec:
        role = sanitize_text(params.get("role", "jit-workload-operator"), max_len=64)
        namespaces: List[str] = params.get("namespaces", [])
        _, allow_pvcs, _ = _normalize_allow_pvcs(params.get("allow_pvcs"))
        reason = sanitize_text(params.get("reason", "Maintenance"), max_len=250)
        max_ttl = int(config.get("k8s_ttl_seconds", self.default_ttl_seconds))
        eff_ttl = max(60, min(int(params.get("ttl_seconds") or max_ttl), max_ttl))
        ttl_min = max(1, eff_ttl // 60)

        ns_display = sanitize_text(", ".join(namespaces), max_len=200)
        pvc_display = sanitize_text(", ".join(allow_pvcs), max_len=200) if allow_pvcs else ""
        title_role = f"{role} + PVC" if allow_pvcs else role
        title = f"🔐 K8s JIT Token ({title_role}) [{verify_code}]"
        caller_disp = caller.k8s_identity or caller.username

        pvc_line = f"Allowed PVCs: {pvc_display}\n" if allow_pvcs else ""
        pvc_suffix = f" (PVCs: {pvc_display})" if allow_pvcs else ""

        message = (
            f"Caller: {caller_disp}\n"
            f"Role: {role}\n"
            f"Namespaces: {ns_display}\n"
            f"{pvc_line}"
            f"Lease TTL: {ttl_min} minutes\n\n"
            f"Reason:\n{reason}"
        )
        return NotificationSpec(
            title=title,
            message=message,
            approve_title=f"Grant {ttl_min}m [{verify_code}]",
            deny_title="Deny",
            approved_title=f"✅ K8s Token Granted [{verify_code}]",
            approved_message=f"Minted {ttl_min}m {role} token in [{ns_display}]{pvc_suffix} for {reason}",
            denied_title=f"❌ K8s Token Denied [{verify_code}]",
            denied_message=f"Rejected {role} in [{ns_display}]{pvc_suffix}",
            timeout_title=f"⏱️ K8s Token Timed Out [{verify_code}]",
            timeout_message=f"Expired without response: {role} in [{ns_display}]{pvc_suffix}",
            command_summary=f"{role} on {ns_display}{pvc_suffix}: {reason}",
        )

    def grant(
        self,
        req_id: str,
        params: Dict[str, Any],
        caller: CallerInfo,
        ttl_seconds: int,
        config: Dict[str, Any],
    ) -> Dict[str, Any]:
        max_ttl = int(config.get("k8s_ttl_seconds", self.default_ttl_seconds))
        ttl_seconds = max(60, min(int(ttl_seconds or max_ttl), max_ttl))
        broker_ns = str(config.get("k8s_broker_namespace", "jit-system")).strip()
        if not NAMESPACE_NAME_REGEX.fullmatch(broker_ns):
            raise ValueError(f"Invalid k8s_broker_namespace '{broker_ns}'")
        sa_prefix = str(config.get("k8s_jit_sa_prefix", "jit-oob-"))
        label_domain = str(config.get("k8s_label_domain", "oob.gate")).rstrip("/")
        role = str(params.get("role", "jit-workload-operator")).strip()
        raw_namespaces = params.get("namespaces", ["default"])
        if not isinstance(raw_namespaces, list) or not raw_namespaces:
            raise ValueError("namespaces must be a non-empty list")
        namespaces: List[str] = []
        for raw_ns in raw_namespaces:
            ns_clean = str(raw_ns).strip()
            if not NAMESPACE_NAME_REGEX.fullmatch(ns_clean):
                raise ValueError(f"Invalid Kubernetes namespace '{ns_clean}'")
            namespaces.append(ns_clean)
        _, allow_pvcs, _ = _normalize_allow_pvcs(params.get("allow_pvcs"))
        short_id = req_id.replace("-", "")[:12]
        sa_name = build_jit_sa_name(sa_prefix, short_id, allow_pvcs)
        q_broker_ns = urllib.parse.quote(broker_ns, safe="")
        q_sa_name = urllib.parse.quote(sa_name, safe="")
        exp_ts = int(time.time()) + ttl_seconds
        exp_iso = datetime.datetime.fromtimestamp(exp_ts, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        annotations = {
            f"{label_domain}/expires-at": str(exp_ts),
            f"{label_domain}/expires-iso": exp_iso,
            f"{label_domain}/reason": sanitize_text(params.get("reason", ""), max_len=200),
            f"{label_domain}/namespaces": ",".join(namespaces),
        }
        if allow_pvcs:
            annotations[f"{label_domain}/allowed-pvcs"] = ",".join(allow_pvcs)

        meta_common = {
            "labels": {
                f"{label_domain}/managed": "true",
                f"{label_domain}/request-id": short_id,
            },
            "annotations": annotations,
        }

        rollback_metadata = {
            "sa_name": sa_name,
            "broker_namespace": broker_ns,
            "namespaces": namespaces,
        }

        try:
            # 1. Create ephemeral ServiceAccount in jit-system
            k8s_api_request(
                "POST",
                f"/api/v1/namespaces/{q_broker_ns}/serviceaccounts",
                {
                    "apiVersion": "v1",
                    "kind": "ServiceAccount",
                    "metadata": {"name": sa_name, "namespace": broker_ns, **meta_common},
                },
                config=config,
            )

            # 2. Create ClusterRoleBinding only for jit-storage-operator (PV/StorageClass only, zero Pod/ConfigMap read)
            if role == "jit-storage-operator":
                k8s_api_request(
                    "POST",
                    "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
                    {
                        "apiVersion": "rbac.authorization.k8s.io/v1",
                        "kind": "ClusterRoleBinding",
                        "metadata": {"name": sa_name, **meta_common},
                        "roleRef": {
                            "apiGroup": "rbac.authorization.k8s.io",
                            "kind": "ClusterRole",
                            "name": "jit-storage-operator",
                        },
                        "subjects": [{"kind": "ServiceAccount", "name": sa_name, "namespace": broker_ns}],
                    },
                    config=config,
                )

            ns_role = "jit-workload-operator" if role == "jit-storage-operator" else role
            for ns in namespaces:
                q_ns = urllib.parse.quote(ns, safe="")
                k8s_api_request(
                    "POST",
                    f"/apis/rbac.authorization.k8s.io/v1/namespaces/{q_ns}/rolebindings",
                    {
                        "apiVersion": "rbac.authorization.k8s.io/v1",
                        "kind": "RoleBinding",
                        "metadata": {"name": sa_name, "namespace": ns, **meta_common},
                        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": ns_role},
                        "subjects": [{"kind": "ServiceAccount", "name": sa_name, "namespace": broker_ns}],
                    },
                    config=config,
                )

            # 3. Mint short-lived JWT via TokenRequest
            tok_resp = k8s_api_request(
                "POST",
                f"/api/v1/namespaces/{q_broker_ns}/serviceaccounts/{q_sa_name}/token",
                {
                    "apiVersion": "authentication.k8s.io/v1",
                    "kind": "TokenRequest",
                    "spec": {"expirationSeconds": ttl_seconds},
                },
                config=config,
            )
            jwt_token = tok_resp["status"]["token"]
        except Exception:
            try:
                self.revoke(req_id, rollback_metadata, config)
            except Exception:
                pass
            raise

        return {
            "status": "approved",
            "token": jwt_token,
            "service_account": f"{broker_ns}:{sa_name}",
            "sa_name": sa_name,
            "broker_namespace": broker_ns,
            "role": role,
            "namespaces": namespaces,
            "allowed_pvcs": allow_pvcs,
            "expires_at": exp_iso,
            "ttl_seconds": ttl_seconds,
        }

    def revoke(self, req_id: str, grant_metadata: Dict[str, Any], config: Dict[str, Any]) -> bool:
        sa_name = str(grant_metadata.get("sa_name") or "").strip()
        broker_ns = str(grant_metadata.get("broker_namespace", config.get("k8s_broker_namespace", "jit-system"))).strip()
        namespaces = grant_metadata.get("namespaces", [])
        if not sa_name or not NAMESPACE_NAME_REGEX.fullmatch(broker_ns):
            return False

        q_sa_name = urllib.parse.quote(sa_name, safe="")
        q_broker_ns = urllib.parse.quote(broker_ns, safe="")

        for ns in namespaces:
            ns_clean = str(ns).strip()
            if ns_clean != "*" and NAMESPACE_NAME_REGEX.fullmatch(ns_clean):
                q_ns = urllib.parse.quote(ns_clean, safe="")
                try:
                    k8s_api_request(
                        "DELETE",
                        f"/apis/rbac.authorization.k8s.io/v1/namespaces/{q_ns}/rolebindings/{q_sa_name}",
                        config=config,
                    )
                except Exception:
                    pass
        try:
            k8s_api_request(
                "DELETE",
                f"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/{q_sa_name}",
                config=config,
            )
        except Exception:
            pass
        try:
            k8s_api_request(
                "DELETE",
                f"/api/v1/namespaces/{q_broker_ns}/serviceaccounts/{q_sa_name}",
                config=config,
            )
        except Exception:
            pass
        return True
