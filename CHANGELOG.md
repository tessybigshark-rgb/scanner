# Changelog

All notable changes to the Lab Vulnerability Scanner are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning follows [Semantic Versioning](https://semver.org/).

## [2.0.0] — 2025-01-01

### Added
- Subdomain enumeration:
  - `crt.sh` passive CT log lookup (`crt.sh_lookup`)
  - DNS brute force against a wordlist (`brute_subs`)
- Nuclei-style JSON template engine:
  - Matchers: `status`, `body.words`, `body.regex`, `header`, `header_missing`
  - Auto-loads all `templates/*.json`
- Authenticated scan mode:
  - Form login via `--login-url`, `--login-user`, `--login-pass`
  - Persistent `requests.Session` cookie jar reused by HTTP + template scans
- HTML dark-theme report (`write_html`) with:
  - Severity summary table
  - Findings table with evidence previews
  - Self-contained (no external CSS/JS)
- New CLI flags: `--root`, `--wordlist`, `--templates`, `--login-url`,
  `--login-user`, `--login-pass`, `--no-subdomain`, `--timeout`
- Termux adaptations:
  - IPv4 forced via `AF_INET` + `gethostbyname`
  - Auto-detect `/sdcard` for report output
- Bundled templates:
  - `exposed-git.json`
  - `missing-hsts.json`
  - `server-status.json`
  - `debug-endpoint.json`
  - `wildcard-cors.json`

### Changed
- `datetime.utcnow()` → `datetime.now(timezone.utc)` (deprecation fix)
- Report save path auto-detects `/sdcard` on Termux, else `$HOME`
- `requests.Session` used globally for HTTP + template scans

### Fixed
- IPv6 resolution failures on Termux Wi-Fi (`gethostbyname` forced)
- `urllib3` insecure-request warning spam suppressed
- `ssl` handshake against IPv6-only hosts falls back to IPv4

### Security
- Added legal notice + scope reminder printed at scan start
- README legal section expanded (CFAA / CMA / EU directive refs)

## [1.0.0] — 2024-12-01

### Added
- Initial release
- TCP port scan on common ports (`COMMON_PORTS`)
- Banner grab (HTTP, generic)
- TLS check: protocol version, cipher, cert expiry, weak cipher detection
- HTTP header audit:
  - Missing security headers
  - Server version / `X-Powered-By` disclosure
  - CORS wildcard check
  - Cookie flag audit (`Secure`, `HttpOnly`)
- Sensitive path probe (`SENSITIVE_PATHS`)
- Basic reflected-input probe (XSS indicator)
- JSON report output
