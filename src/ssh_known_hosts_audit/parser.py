from __future__ import annotations

import base64
import hashlib
from pathlib import Path


def fingerprint(encoded_key: str) -> str:
    raw = base64.b64decode(encoded_key.encode("ascii"), validate=True)
    value = base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")
    return "SHA256:" + value


def audit_file(path: Path) -> dict:
    entries = []
    issues = []
    seen = {}
    fingerprints = {}
    for line_number, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        marker = None
        if parts and parts[0].startswith("@"):
            marker = parts.pop(0)
            if marker not in {"@cert-authority", "@revoked"}:
                issues.append({"line": line_number, "kind": "unknown-marker", "detail": marker})
        if len(parts) < 3:
            issues.append({"line": line_number, "kind": "malformed", "detail": "expected hostnames, key type, and key data"})
            continue
        hosts, key_type, key_data = parts[:3]
        try:
            key_fingerprint = fingerprint(key_data)
        except (ValueError, UnicodeEncodeError):
            issues.append({"line": line_number, "kind": "invalid-key-data", "detail": "public key is not valid base64"})
            continue
        identity = (marker or "", hosts, key_type, key_fingerprint)
        if identity in seen:
            issues.append({"line": line_number, "kind": "duplicate-entry", "detail": f"duplicates line {seen[identity]}"})
        else:
            seen[identity] = line_number
        previous = fingerprints.setdefault(key_fingerprint, [])
        if previous and hosts not in previous:
            issues.append({"line": line_number, "kind": "reused-fingerprint", "detail": "same public key fingerprint appears under another host pattern"})
        previous.append(hosts)
        entries.append({
            "line": line_number,
            "marker": marker,
            "hosts": hosts,
            "hashed_host_pattern": hosts.startswith("|1|"),
            "key_type": key_type,
            "fingerprint": key_fingerprint,
        })
    return {"entries": entries, "issues": issues, "entry_count": len(entries)}
