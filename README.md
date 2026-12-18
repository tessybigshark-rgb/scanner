```
 ████████╗███████╗██████╗ ███╗   ███╗██╗   ██╗██╗  ██╗
 ╚══██╔══╝██╔════╝██╔══██╗████╗ ████║██║   ██║╚██╗██╔╝
    ██║   █████╗  ██████╔╝██╔████╔██║██║   ██║ ╚███╔╝
    ██║   ██╔══╝  ██╔══██╗██║╚██╔╝██║██║   ██║ ██╔██╗
    ██║   ███████╗██║  ██║██║ ╚═╝ ██║╚██████╔╝██╔╝ ██╗
    ╚═╝   ╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝ ╚═════╝ ╚═╝  ╚═╝
        ┌─────────────────────────────────────────────┐
        │  L A B   V U L N E R A B I L I T Y   S C A N  │
        │  n e r        ──  v 2 . 0  ──        t e r m u x │
        └─────────────────────────────────────────────┘
```

<h1 align="center">Termux Lab Vulnerability Scanner</h1>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.8%2B-blue?style=flat-square&logo=python" />
  <img src="https://img.shields.io/badge/platform-termux%20%7C%20linux%20%7C%20macos-black?style=flat-square" />
  <img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" />
  <img src="https://img.shields.io/badge/version-2.0.0-success?style=flat-square" />
  <img src="https://img.shields.io/badge/scope-authorized%20targets%20only-red?style=flat-square" />
</p>

---

## ⚠️ Legal Notice & Disclaimer

> **This tool is for systems you OWN or have WRITTEN AUTHORIZATION to test.**
>
> Unauthorized scanning is illegal in most jurisdictions — including the
> Computer Fraud and Abuse Act (US), Computer Misuse Act (UK), and EU
> Directive 2013/40/EU. By using this tool you accept full responsibility
> for your actions and confirm you have permission to test every target
> you point it at.
>
> The authors accept **no liability** for misuse, damage, or legal
> consequences arising from use of this software.

**Authorized targets include:**
- `localhost` / `127.0.0.1` / your own VM
- Domains you registered and control
- Systems covered by a signed pentest contract
- Bug bounty scopes you've enrolled in
- CTF / lab environments (HackTheBox, TryHackMe, DVWA, etc.)

**Never point it at:**
- Random internet hosts
- Third-party services
- Anything you don't have written permission to test

---

## 📖 Overview

A pure-Python vulnerability scanner built for **Termux on Android**, **Linux**,
and **macOS**, designed for lab environments and authorized security testing.
No external binaries required — everything runs on `requests` + stdlib.

### Features

| Module | Description | Status |
|--------|-------------|--------|
| 🔍 **Port Scanner** | TCP connect scan on common ports (IPv4 forced for Termux) | ✅ |
| 🔐 **TLS Checker** | Certificate inspection, protocol version, weak cipher detection | ✅ |
| 🛡️ **HTTP Auditor** | Security header audit, cookie flags, CORS misconfig | ✅ |
| 📂 **Path Probe** | Sensitive file detection (`.git`, `.env`, `/admin`, etc.) | ✅ |
| 🌐 **Subdomain Enum** | `crt.sh` passive lookup + DNS brute force | ✅ |
| ⚙️ **Template Engine** | Nuclei-style JSON templates (status/body/header matchers) | ✅ |
| 🔑 **Auth Mode** | Form login → persistent session cookies | ✅ |
| 📊 **HTML Report** | Dark-theme report with severity table + evidence | ✅ |
| 📄 **JSON Report** | Machine-readable output for further analysis | ✅ |
| 🧵 **Concurrency** | Threaded scans for faster enum + templates | 🚧 roadmap |

---

## 📂 Project Structure

```
lab-scanner/
├── scanner.py                  ← main scanner (single file)
├── templates/                  ← Nuclei-style JSON templates
│   ├── exposed-git.json
│   ├── missing-hsts.json
│   ├── server-status.json
│   ├── debug-endpoint.json
│   └── wildcard-cors.json
├── subdomains.txt              ← optional wordlist (one per line)
├── requirements.txt            ← pip dependencies
├── LICENSE                     ← MIT
├── CHANGELOG.md                ← version history
└── README.md                   ← this file
```

---

## 📱 Installation on Termux (Android)

Full step-by-step from a fresh Termux install to a working scanner.

### 1. Install Termux

> ⚠️ **Do NOT use the Play Store version** — it's outdated and broken.
> Install from **F-Droid** or **GitHub**:

- **F-Droid:** https://f-droid.org/packages/com.termux/
- **GitHub:** https://github.com/termux/termux-app/releases

### 2. Update packages

```bash
pkg update && pkg upgrade -y
```

If prompted about config files, press **Enter** to keep defaults (or `Y` to accept new).

### 3. Install Python + git

```bash
pkg install python git -y
```

Verify:

```bash
python --version
# Python 3.11.x
```

### 4. Install dependencies

```bash
pip install --upgrade pip
pip install requests beautifulsoup4
```

Optional extras:

```bash
pip install dnspython      # faster DNS resolution for subdomain enum
```

### 5. Enable storage access (optional)

Lets the scanner save reports to `/sdcard` so you can open them in any file manager.

```bash
termux-setup-storage
```

Tap **Allow** on the Android permission prompt.

### 6. Get the scanner

**Option A — clone from Git:**

```bash
git clone https://github.com/tessybigshark-rgb/scanner.git
cd scanner
```

**Option B — manual:**

```bash
mkdir -p ~/lab-scanner/templates
cd ~/lab-scanner
nano scanner.py          # paste scanner.py content
# repeat for each templates/*.json
```

### 7. Verify install

```bash
python -c "import requests, ssl, socket, json; print('✔ ready')"
```

Expected output:

```
✔ ready
```

---

## 💻 Installation on Linux / macOS

### Debian / Ubuntu

```bash
sudo apt update
sudo apt install -y python3 python3-pip git
pip3 install --user requests beautifulsoup4
git clone https://github.com/tessybigshark-rgb/scanner.git
cd scanner
python3 -c "import requests, ssl, socket, json; print('✔ ready')"
```

### Fedora / RHEL

```bash
sudo dnf install -y python3 python3-pip git
pip3 install --user requests beautifulsoup4
git clone https://github.com/tessybigshark-rgb/scanner.git
cd scanner
```

### Arch

```bash
sudo pacman -S --needed python python-pip git
pip install --user requests beautifulsoup4
git clone https://github.com/tessybigshark-rgb/scanner.git
cd scanner
```

### macOS

```bash
brew install python git
pip3 install requests beautifulsoup4
git clone https://github.com/tessybigshark-rgb/scanner.git
cd scanner
```

### Windows (WSL recommended)

```bash
# inside WSL2 (Ubuntu)
sudo apt update && sudo apt install -y python3 python3-pip git
pip3 install requests beautifulsoup4
git clone https://github.com/tessybigshark-rgb/scanner.git
cd scanner
```

---

## 🎯 Usage

### Basic scan

```bash
python scanner.py https://yourlab.local
```

### Full scan (subdomain enum + templates + HTML report)

```bash
python scanner.py https://yourlab.local --root yourlab.local
```

### Authenticated scan

```bash
python scanner.py https://yourlab.local \
  --root yourlab.local \
  --login-url /login \
  --login-user admin \
  --login-pass secret
```

### All flags

| Flag | Description | Default |
|------|-------------|---------|
| `target` | Target URL (required, positional) | — |
| `--root DOMAIN` | Root domain for subdomain enum | auto-detected |
| `--wordlist FILE` | Subdomain wordlist | `subdomains.txt` |
| `--templates DIR` | Template folder | `templates/` |
| `--login-url PATH` | Login endpoint path | — |
| `--login-user USER` | Username for auth | — |
| `--login-pass PASS` | Password for auth | — |
| `--no-subdomain` | Skip subdomain enumeration | off |
| `--timeout SECONDS` | Per-request timeout | `6` |

---

## 📊 Reports

After a run you'll get two files:

```
scan_YYYYMMDD_HHMMSS.json      ← machine-readable findings
report_YYYYMMDD_HHMMSS.html    ← dark-theme HTML report
```

### Report locations

| Storage setup | Location |
|---------------|----------|
| `termux-setup-storage` **done** | `/sdcard/scan_*.json` and `/sdcard/report_*.html` |
| **not** done | `~/scan_*.json` and `~/report_*.html` |
| Linux / macOS | `~/scan_*.json` and `~/report_*.html` |

### Open the HTML report

```bash
# Termux
termux-open /sdcard/report_20250101_120000.html

# Linux
xdg-open ~/report_20250101_120000.html

# macOS
open ~/report_20250101_120000.html
```

### Pull to PC from Android

```bash
adb pull /sdcard/report_20250101_120000.html .
```

### HTML report includes

- Severity summary table (HIGH / MEDIUM / LOW / INFO)
- Full findings table with evidence previews
- Self-contained (no external CSS/JS)
- Dark theme

---

## 🧩 Template Format

Templates are plain JSON — drop a new `.json` in `templates/` and the engine
picks it up on next run. No code change needed.

```json
{
  "id": "exposed-git",
  "severity": "HIGH",
  "category": "exposure",
  "request": {
    "method": "GET",
    "path": "/.git/HEAD",
    "headers": {}
  },
  "matchers": [
    {"type": "status", "values": [200]},
    {"type": "body", "words": ["ref:", "refs/heads"]}
  ],
  "detail": "Exposed .git directory — source code leak."
}
```

### Supported matchers

| Type | Keys | Meaning |
|------|------|---------|
| `status` | `values` | HTTP status in list |
| `body` | `words`, `regex` | Body contains words / matches regex |
| `header` | `name`, `values` | Header value in list |
| `header_missing` | `name` | Header absent from response |

All matchers must pass for the finding to be emitted.

---

## 🛡️ What it actually checks

| Check | Real? | Notes |
|-------|-------|-------|
| TCP port scan | ✅ | `socket.connect_ex` — IPv4 forced |
| TLS handshake | ✅ | `ssl` + cert inspection |
| HTTP headers | ✅ | `requests` + real response inspection |
| Path exposure | ✅ | Real HTTP GETs, real status codes |
| Subdomain (crt.sh) | ✅ | Passive CT log lookup |
| Subdomain (brute) | ✅ | Real DNS resolution |
| Template engine | ✅ | Real HTTP requests per template |
| Auth login | ✅ | Real POST + cookie jar persistence |

No simulations. No fake findings.

---

## ⚙️ Termux Notes

- **IPv4 forced** — Termux on Wi-Fi often has broken IPv6; all socket ops
  use `AF_INET` and `gethostbyname`
- **Report path** — auto-detects `/sdcard` if `termux-setup-storage` was run,
  else falls back to `$HOME`
- **No `nmap` required** — pure socket scan works out of the box
- **Background jobs** — Termux kills them; run in foreground
- **Android 10+** — may need storage permission via Android Settings

---

## 🔧 Troubleshooting

### `pip install requests` fails

```bash
pip install --upgrade pip
pip install requests --no-cache-dir
```

If it still fails (rare, older Termux):

```bash
pkg install python-cryptography python-openssl -y
pip install requests --no-cache-dir
```

### `ModuleNotFoundError: requests`

You installed with `pip` but Python is using a different interpreter. Fix:

```bash
python -m pip install requests
```

### `ssl` import error

Rebuild Python's SSL support:

```bash
pkg install openssl -y
pkg reinstall python -y
```

### `termux-setup-storage` not working

Make sure Termux has storage permission:

**Android Settings → Apps → Termux → Permissions → Storage → Allow**

Then re-run:

```bash
termux-setup-storage
```

### Scanner hangs on port scan

Termux on mobile data may have high latency. Reduce timeout in `scanner.py`:

```python
TIMEOUT = 6          # change to 3
s.settimeout(1.5)    # change to 1.0
```

### `crt.sh` subdomain lookup times out

Network issue — brute force still runs. Or skip subdomain enum entirely:

```bash
python scanner.py https://yourlab.local --no-subdomain
```

### `dns` resolution fails for subdomains

```bash
pip install dnspython
```

If still failing, check your DNS:

```bash
pkg install dnsutils -y
nslookup yourlab.local
```

### `nmap` not found (if you use the optional integration)

```bash
pkg install nmap -y
```

---

## ❓ FAQ

**Q: Is this legal to use?**
A: Only against systems you own or have written permission to test. See the
Legal Notice at the top.

**Q: Does it work on the Play Store Termux?**
A: No. The Play Store version is outdated and broken. Use F-Droid or GitHub.

**Q: Does it need root?**
A: No. Everything runs as a normal user.

**Q: Can it scan iOS?**
A: No — Termux is Android-only. On iOS use a Linux VPS or a Mac.

**Q: Does it work over mobile data?**
A: Yes, but latency is higher. Lower `TIMEOUT` to 3 if scans hang.

**Q: Why does the subdomain enum only show some subdomains?**
A: `crt.sh` returns anything ever seen in CT logs. DNS brute is limited to
your wordlist. Add entries to `subdomains.txt` for your own infra.

**Q: Can I add my own checks?**
A: Yes — drop a `.json` in `templates/` or add a function in `scanner.py`.

**Q: Does it support token/JSON auth?**
A: Not out of the box — only form login. Open an issue with your login flow
and it can be adapted.

**Q: Does it do OOB / DNS callbacks?**
A: No. It's HTTP-based checks only, no raw sockets for exploit testing.

**Q: Will it find all vulnerabilities?**
A: No. It's a lightweight lab scanner — not a replacement for Nessus,
OpenVAS, or Burp Suite.

**Q: Can I use it commercially?**
A: Yes — MIT license, just keep the license header.

**Q: How do I update it?**
A: `git pull` in the repo directory, then `pip install -r requirements.txt`.

---

## 🧹 Uninstall / Clean

```bash
# remove the scanner
rm -rf ~/lab-scanner

# remove Python deps
pip uninstall -y requests beautifulsoup4 dnspython

# remove reports
rm -f /sdcard/scan_*.json /sdcard/report_*.html
rm -f ~/scan_*.json ~/report_*.html
```

---

## 📋 Quick Reference (one-shot install)

### Termux

```bash
pkg update && pkg upgrade -y && \
pkg install python git -y && \
pip install --upgrade pip && \
pip install requests beautifulsoup4 && \
termux-setup-storage && \
git clone https://github.com/YOURUSER/lab-scanner.git && \
cd lab-scanner && \
python -c "import requests, ssl, socket, json; print('✔ ready')"
```

Then:

```bash
python scanner.py https://yourlab.local --root yourlab.local
```

### Linux / macOS

```bash
pip3 install --user requests beautifulsoup4 && \
git clone https://github.com/YOURUSER/lab-scanner.git && \
cd lab-scanner && \
python3 scanner.py https://yourlab.local --root yourlab.local
```

---

## 📜 License

MIT — see [`LICENSE`](LICENSE) for full text.

```
MIT License

Copyright (c) 2025 tessybigshark

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 🔄 Changelog

See [`CHANGELOG.md`](CHANGELOG.md) for full history.

### v2.0.0 — 2025-01-01

**Added**
- Subdomain enumeration (`crt.sh` + DNS brute)
- Nuclei-style JSON template engine
- Authenticated scan mode (form login → persistent session)
- HTML dark-theme report
- Termux-specific adaptations (IPv4 force, `/sdcard` path detection)
- `--no-subdomain`, `--timeout` flags

**Changed**
- Deprecated `datetime.utcnow()` → `datetime.now(timezone.utc)`
- Report save path auto-detects `/sdcard` on Termux

**Fixed**
- IPv6 resolution failure on Termux Wi-Fi
- `urllib3` insecure-request warning spam

### v1.0.0 — 2024-12-01

- Initial release: port scan, TLS check, HTTP audit, path probe, JSON report

---

## 🤝 Contributing

1. Fork the repo
2. Create a branch: `git checkout -b feature/my-check`
3. Add a template in `templates/` or a check in `scanner.py`
4. Test against your **own** lab environment only
5. Commit: `git commit -m "feat: add my-check template"`
6. Push: `git push origin feature/my-check`
7. Open a PR with a clear description

**Guidelines:**
- Follow existing code style (PEP 8, 4-space indent)
- One feature per PR
- Include a test or template demonstrating the change
- No contributions that target unauthorized systems

---

## 🗺️ Roadmap

- [x] Port scan
- [x] TLS check
- [x] HTTP header audit
- [x] Path exposure probe
- [x] Subdomain enum (crt.sh + brute)
- [x] Template engine
- [x] Auth mode
- [x] HTML + JSON reports
- [ ] Threaded concurrency (ThreadPoolExecutor)
- [ ] YAML template support
- [ ] Nmap `-sV` integration when installed
- [ ] `urllib`-only fallback (zero pip installs)
- [ ] Multi-step auth (JSON/token)
- [ ] CSV report export
- [ ] Slack/Discord webhook notifications

---

## 🙏 Credits

- **Nuclei** (ProjectDiscovery) — inspiration for the template engine format
- **crt.sh** (Sectigo) — Certificate Transparency log API
- **requests** (Kenneth Reitz) — HTTP library
- **Termux** (Fredrik Fornwall + team) — Linux on Android

---

## 📚 Resources

- **Nuclei templates** — https://github.com/projectdiscovery/nuclei-templates
- **OWASP Testing Guide** — https://owasp.org/www-project-web-security-testing-guide/
- **crt.sh** — https://crt.sh/
- **Termux wiki** — https://wiki.termux.com/

---

<p align="center">
  <sub>Built for authorized security testing · Use responsibly · Scan only what you own</sub>
</p>

<p align="center">
  <a href="#top">↑ back to top</a>
</p>
