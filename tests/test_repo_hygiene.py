"""
test_repo_hygiene.py - Guardrails ensuring no personal email addresses, internal branding,
or private LAN/CGNAT addresses leak back into tracked files of the public repository.
"""

from __future__ import annotations

import ipaddress
import re
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# Split literal fragments so this test module does not match its own scan rules.
FORBIDDEN_BRAND_RE = re.compile(r"lock" + r"labs?", re.IGNORECASE)
PERSONAL_EMAIL_RE = re.compile(
    r"[A-Za-z0-9._%+-]+@(?:gm" + r"ail|yah" + r"oo|outl" + r"ook)\.com\b",
    re.IGNORECASE,
)
IPV4_RE = re.compile(r"(?<![0-9.])((?:\d{1,3}\.){3}\d{1,3})(?![0-9.])")

# RFC 5737 documentation blocks, loopback, unspecified, and the HA Supervisor container fixture.
ALLOWED_IPV4_LITERALS = frozenset({"0.0.0.0", "127.0.0.1", "172.30.32.1"})
ALLOWED_IPV4_NETWORKS = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)
CGNAT_NETWORK = ipaddress.IPv4Network(((100 << 24) | (64 << 16), 10))


def _iter_repo_text_files() -> list[Path]:
    try:
        out = subprocess.check_output(
            ["git", "ls-files", "-z"],
            cwd=REPO_ROOT,
            text=True,
            stderr=subprocess.DEVNULL,
        )
        paths = [REPO_ROOT / p for p in out.split("\0") if p]
    except (OSError, subprocess.CalledProcessError):
        paths = [
            p
            for p in REPO_ROOT.rglob("*")
            if p.is_file()
            and ".git" not in p.parts
            and "__pycache__" not in p.parts
            and not any(part.endswith(".egg-info") for part in p.parts)
        ]
    return [p for p in paths if p.is_file()]


class TestRepoHygiene(unittest.TestCase):
    def test_no_personal_emails_internal_branding_or_private_lan_ips(self) -> None:
        violations: list[str] = []

        for file_path in _iter_repo_text_files():
            rel = file_path.relative_to(REPO_ROOT).as_posix()
            try:
                content = file_path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue

            for lineno, line in enumerate(content.splitlines(), start=1):
                if PERSONAL_EMAIL_RE.search(line):
                    violations.append(f"{rel}:{lineno}: personal email address found")
                if FORBIDDEN_BRAND_RE.search(line):
                    violations.append(f"{rel}:{lineno}: internal brand reference found")
                for match in IPV4_RE.finditer(line):
                    raw_ip = match.group(1)
                    try:
                        addr = ipaddress.IPv4Address(raw_ip)
                    except ValueError:
                        continue
                    if raw_ip in ALLOWED_IPV4_LITERALS:
                        continue
                    if any(addr in net for net in ALLOWED_IPV4_NETWORKS):
                        continue
                    if addr.is_private or addr in CGNAT_NETWORK:
                        violations.append(f"{rel}:{lineno}: private/CGNAT IPv4 address {raw_ip} found")

        self.assertEqual(violations, [], "Repository hygiene violations:\n" + "\n".join(violations))


if __name__ == "__main__":
    unittest.main()
