<p align="center"><img src="https://capsule-render.vercel.app/api?type=waving&color=0:111827,100:0f766e&height=180&section=header&text=ssh-known-hosts-audit&fontSize=38&fontColor=ffffff&animation=fadeIn" alt="Animated wave header"/></p>
<p align="center"><img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=22&duration=3000&pause=900&color=14B8A6&center=true&vCenter=true&width=720&lines=Audit+OpenSSH+known_hosts;Find+duplicates+without+network+access" alt="Animated typing title"/></p>
<p align="center"><img src="https://img.shields.io/github/license/CyberLoop-dev/ssh-known-hosts-audit" alt="License"/> <img src="https://img.shields.io/github/languages/top/CyberLoop-dev/ssh-known-hosts-audit" alt="Language"/> <img src="https://img.shields.io/github/stars/CyberLoop-dev/ssh-known-hosts-audit?style=flat" alt="Stars"/> <img src="https://img.shields.io/github/last-commit/CyberLoop-dev/ssh-known-hosts-audit" alt="Last commit"/></p>
<p align="center"><img src="assets/mark.svg" width="112" alt="Project mark"/></p>

# 🧭 Overview
A read-only Python auditor for OpenSSH known_hosts files that finds malformed entries, duplicate host-key records, and repeated key fingerprints. It reads only the supplied public host-key inventory. Hashed host patterns are treated as opaque values; the tool does not contact hosts, decrypt hashed names, or access private keys.

# ✨ Features
- 🔎 Parses common OpenSSH known_hosts records and marker fields
- 🔐 Calculates SHA-256 fingerprints from public key blobs
- ♻️ Finds repeated host/key entries and reused fingerprints
- 🧩 Recognizes hashed host patterns without attempting to reveal names
- 🛡️ Runs offline and never changes the source file

# 🎬 Demo
```bash
ssh-known-hosts-audit examples/known_hosts
```
The sample contains intentionally repeated entries. No hosted demo is provided.

# 🚀 Quick Start
Requires Python 3.10+.
```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install -e .
ssh-known-hosts-audit ~/.ssh/known_hosts
```
Use `--json` for machine-readable output. The command is read-only.

# 🧰 Tech Stack
- 🐍 Python 3.10+
- 📦 Standard library only
- 🔐 SHA-256 public-key fingerprints

# 🗂️ Folder Structure
```text
src/ssh_known_hosts_audit/  parser and CLI
examples/                   safe sample entries
tests/                      parser tests
assets/                     custom SVG mark
```

# 🗺️ Roadmap
- [ ] Add optional import of ssh-keygen fingerprint output
- [ ] Add host-pattern overlap hints for wildcard entries
- [ ] Add SARIF output for configuration review

# 🤝 Contributing
Issues and pull requests are welcome. Keep the tool offline, read-only, and limited to public host-key metadata.

# 📄 License
MIT License. See [LICENSE](LICENSE).

<p align="center"><img src="https://capsule-render.vercel.app/api?type=waving&color=0:0f766e,100:111827&height=100&section=footer" alt="Animated wave footer"/></p>
