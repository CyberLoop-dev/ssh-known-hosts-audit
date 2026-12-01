import argparse
import json
import sys
from pathlib import Path
from .parser import audit_file


def main():
    parser = argparse.ArgumentParser(description="Audit an OpenSSH known_hosts file without network access.")
    parser.add_argument("known_hosts", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    try:
        result = audit_file(args.known_hosts)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for item in result["entries"]:
            host = "[hashed host]" if item["hashed_host_pattern"] else item["hosts"]
            print(f"line {item['line']}: {host} {item['key_type']} {item['fingerprint']}")
        for issue in result["issues"]:
            print(f"WARNING line {issue['line']}: {issue['kind']} — {issue['detail']}")
        print(f"{result['entry_count']} valid entry/entries; {len(result['issues'])} finding(s)")
    return 1 if result["issues"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
