from pathlib import Path
from ssh_known_hosts_audit.parser import audit_file


def test_reports_duplicate_host_key(tmp_path: Path):
    sample = "host ssh-ed25519 QUJD\nhost ssh-ed25519 QUJD\n"
    path = tmp_path / "known_hosts"
    path.write_text(sample, encoding="utf-8")
    result = audit_file(path)
    assert any(item["kind"] == "duplicate-entry" for item in result["issues"])
