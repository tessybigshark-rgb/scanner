#!/usr/bin/env python3
"""
Termux Lab Vulnerability Scanner — targets you OWN or are AUTHORIZED to test.
Features: port scan, TLS check, HTTP audit, path probe, subdomain enum,
          Nuclei-style template engine, authenticated scan, HTML + JSON report,
          local SQLite event database, retention, compression, archive rotation,
          opt-in sync to a self-hosted endpoint.

Usage: python scanner.py https://yourlab.local [options]
"""

import sys, os, re, json, socket, ssl, glob, argparse, subprocess
from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin
import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

# ============================================================
#  BRANDING — edit these 4 lines
# ============================================================
AUTHOR    = "TESSYBIGSHARK"
HANDLE    = "@SHODAN"
TOOL_NAME = "VULN SCANNER"
VERSION   = "2.0.0"
# ============================================================

TIMEOUT = 6
UA = "TermuxLabScanner/2.0 (authorized)"
findings = []
session = requests.Session()
session.headers["User-Agent"] = UA

# ============================================================
#  DATABASE — local SQLite event log (optional, graceful fallback)
# ============================================================
try:
    import db as _db
    _conn = _db.connect()
    _scan_id = None
except Exception as _e:
    print(f"[!] db disabled: {_e}")
    _db = None
    _conn = None
    _scan_id = None

# ============================================================
#  BANNER / HELP
# ============================================================
BANNER = r"""
 ████████╗███████╗██████╗ ███╗   ███╗██╗   ██╗██╗  ██╗
 ╚══██╔══╝██╔════╝██╔══██╗████╗ ████║██║   ██║╚██╗██╔╝
    ██║   █████╗  ██████╔╝██╔████╔██║██║   ██║ ╚███╔╝
    ██║   ██╔══╝  ██╔══██╗██║╚██╔╝██║██║   ██║ ██╔██╗
    ██║   ███████╗██║  ██║██║ ╚═╝ ██║╚██████╔╝██╔╝ ██╗
    ╚═╝   ╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝ ╚═════╝ ╚═╝  ╚═╝
"""

def print_banner():
    print(BANNER)
    print("  ┌────────────────────────────────────────────────────┐")
    print(f"  │  {TOOL_NAME:<48} │")
    print(f"  │  v{VERSION:<46} │")
    print(f"  │  by {AUTHOR:<44} │")
    print(f"  │  {HANDLE:<48} │")
    print("  └────────────────────────────────────────────────────┘")

def print_help():
    print(f"""
{TOOL_NAME} v{VERSION} — by {AUTHOR} ({HANDLE})

USAGE
  python scanner.py <target-url> [options]

TARGET
  <target-url>              URL to scan (required)
                            example: https://yourlab.local

OPTIONS
  --root DOMAIN             Root domain for subdomain enum
                            (default: auto-detected from target)
  --wordlist FILE           Subdomain wordlist
                            (default: subdomains.txt)
  --templates DIR           Template folder
                            (default: templates/)
  --login-url PATH          Login endpoint path for auth mode
  --login-user USER         Username for auth
  --login-pass PASS         Password for auth
  --no-subdomain            Skip subdomain enumeration
  --timeout SECONDS         Per-request timeout (default: 6)
  --prune-days DAYS         Archive scans older than DAYS after this run
  --size-cap-mb MB          Keep DB under MB after this run
  --sync-endpoint URL       POST scan to this self-hosted endpoint (opt-in)
  --i-consent               Confirm opt-in sync for this run
  -h, --help                Show this help
  -v, --version             Show version

EXAMPLES
  # basic scan
  python scanner.py https://yourlab.local

  # full scan + subdomain enum
  python scanner.py https://yourlab.local --root yourlab.local

  # authenticated scan
  python scanner.py https://yourlab.local \\
    --root yourlab.local \\
    --login-url /login \\
    --login-user admin \\
    --login-pass secret

  # skip subdomain enum
  python scanner.py https://yourlab.local --no-subdomain

  # prune old scans after this run
  python scanner.py https://yourlab.local --prune-days 30

  # keep DB under 200 MB
  python scanner.py https://yourlab.local --size-cap-mb 200

  # opt-in sync to your own server
  python db.py --grant-consent
  python scanner.py https://yourlab.local \\
    --sync-endpoint https://myserver.example.com/scan \\
    --i-consent

LEGAL
  Only scan systems you OWN or have WRITTEN permission to test.
  Unauthorized scanning is illegal (CFAA / CMA / EU Directive 2013/40/EU).

REPORTS
  JSON  -> /sdcard/scan_*.json   (Termux with storage)
        -> ~/scan_*.json          (elsewhere)
  HTML  -> /sdcard/report_*.html (Termux with storage)
        -> ~/report_*.html        (elsewhere)
  DB    -> ~/.lab-scanner/events.db
  Archive -> ~/.lab-scanner/archive/*.json.gz

{TOOL_NAME} v{VERSION} · {AUTHOR} · {HANDLE}
""")

# ============================================================
#  HELPERS
# ============================================================
def now():
    return datetime.now(timezone.utc).isoformat()

def add(sev, cat, title, detail, ev=""):
    findings.append(dict(severity=sev, category=cat, title=title,
                         detail=detail, evidence=ev))
    if _db and _conn is not None and _scan_id is not None:
        try:
            _db.log_event(_conn, _scan_id, sev, cat, title, detail, ev)
        except Exception as _e:
            print(f"[!] db log_event failed: {_e}")
    print(f"[{sev:8}] {cat:22} {title}")

def resolve_ipv4(host):
    try:
        return socket.gethostbyname(host)
    except Exception:
        return None

# ============================================================
#  AUTH
# ============================================================
def login(base, login_url, user, password):
    if not login_url:
        return False
    url = urljoin(base + "/", login_url.lstrip("/"))
    print(f"\n[*] Auth: POST {url}")
    try:
        r = session.post(url, data={"username": user, "password": password},
                         timeout=TIMEOUT, verify=False, allow_redirects=True)
        print(f"    login status={r.status_code} cookies={len(session.cookies)}")
        if session.cookies:
            add("INFO", "auth", "Authenticated session acquired",
                f"{len(session.cookies)} cookie(s)", str(r.status_code))
            return True
        add("MEDIUM", "auth", "Login returned no cookies",
            "Auth may have failed or site uses token auth.")
    except Exception as e:
        add("MEDIUM", "auth", "Login failed", str(e))
    return False

# ============================================================
#  SUBDOMAIN ENUM
# ============================================================
def crtsh_lookup(root):
    subs = set()
    try:
        r = requests.get(
            f"https://crt.sh/?q=%25.{root}&output=json",
            timeout=20, headers={"User-Agent": UA})
        if r.status_code == 200:
            for row in r.json():
                for name in row.get("name_value", "").splitlines():
                    name = name.strip().lower()
                    if name.endswith("." + root) and "*" not in name:
                        subs.add(name)
    except Exception as e:
        print(f"    crt.sh failed: {e}")
    return subs

def brute_subs(root, wordlist):
    subs = set()
    words = ["www", "api", "dev", "staging", "test", "admin",
             "mail", "ftp", "vpn", "portal", "app", "blog", "cdn",
             "git", "jenkins", "grafana", "kibana", "db"]
    if wordlist and os.path.exists(wordlist):
        with open(wordlist) as f:
            words = [l.strip() for l in f
                     if l.strip() and not l.startswith("#")]
    for w in words:
        fqdn = f"{w}.{root}"
        if resolve_ipv4(fqdn):
            subs.add(fqdn)
    return subs

def subdomain_enum(root, wordlist=None):
    print(f"\n[*] Subdomain enum for {root}")
    subs = crtsh_lookup(root)
    print(f"    crt.sh: {len(subs)}")
    bf = brute_subs(root, wordlist)
    print(f"    brute : {len(bf)}")
    all_subs = sorted(subs | bf)
    for s in all_subs:
        print(f"    {s}")
        add("INFO", "subdomain", f"Subdomain: {s}", "", s)
    return all_subs

# ============================================================
#  TEMPLATE ENGINE
# ============================================================
def load_templates(folder="templates"):
    templates = []
    for p in sorted(glob.glob(os.path.join(folder, "*.json"))):
        try:
            with open(p) as f:
                templates.append(json.load(f))
        except Exception as e:
            print(f"    bad template {p}: {e}")
    return templates

def match_template(tpl, resp):
    for m in tpl.get("matchers", []):
        t = m.get("type")
        if t == "status":
            if resp.status_code not in m.get("values", []):
                return False
        elif t == "body":
            body = resp.text
            if "words" in m:
                if not all(w in body for w in m["words"]):
                    return False
            if "regex" in m:
                if not re.search(m["regex"], body):
                    return False
        elif t == "header":
            hv = resp.headers.get(m["name"], "")
            if hv not in m.get("values", []):
                return False
        elif t == "header_missing":
            if m["name"].lower() in {k.lower() for k in resp.headers}:
                return False
    return True

def run_templates(base, templates):
    print(f"\n[*] Template engine: {len(templates)} templates")
    for tpl in templates:
        req = tpl.get("request", {})
        path = req.get("path", "/")
        url = urljoin(base + "/", path.lstrip("/"))
        try:
            r = session.request(
                req.get("method", "GET"), url,
                headers=req.get("headers", {}),
                timeout=TIMEOUT, verify=False, allow_redirects=False)
            if match_template(tpl, r):
                add(tpl.get("severity", "INFO"),
                    tpl.get("category", "template"),
                    tpl.get("id", "unknown"),
                    tpl.get("detail", ""),
                    r.text[:200])
            else:
                print(f"    miss  {tpl.get('id')}")
        except Exception as e:
            print(f"    err   {tpl.get('id')}: {e}")

# ============================================================
#  PORT / TLS / HTTP
# ============================================================
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
                3306, 5432, 6379, 8080, 8443, 27017]

def port_scan(host):
    ip = resolve_ipv4(host)
    if not ip:
        add("HIGH", "dns", "Cannot resolve host", host)
        return []
    print(f"\n[*] Port scan {host} ({ip})")
    openp = []
    for port in COMMON_PORTS:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.5)
        try:
            if s.connect_ex((ip, port)) == 0:
                openp.append(port)
                if _db and _conn is not None and _scan_id is not None:
                    try:
                        _db.log_port(_conn, _scan_id, port, "open")
                    except Exception as _e:
                        print(f"[!] db log_port failed: {_e}")
                print(f"    {port}/tcp OPEN")
                if port in (23, 445, 3306, 5432, 6379, 27017):
                    add("HIGH", "exposed-service",
                        f"Port {port} exposed", "")
        except Exception:
            pass
        finally:
            s.close()
    return openp

def tls_check(host):
    ip = resolve_ipv4(host)
    if not ip:
        return
    print(f"\n[*] TLS {host}:443")
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((ip, 443), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                proto = ss.version()
                cipher = ss.cipher()
                cert = ss.getpeercert()
                print(f"    proto={proto} cipher={cipher[0]}")
                if proto in ("TLSv1", "TLSv1.1"):
                    add("HIGH", "tls", f"Deprecated TLS ({proto})", "")
                if any(w in cipher[0] for w in ("RC4", "DES", "MD5")):
                    add("HIGH", "tls", "Weak cipher", cipher[0], cipher[0])
                print(f"    cert expires: {cert.get('notAfter')}")
    except Exception as e:
        add("MEDIUM", "tls", "TLS failed", str(e))

SECURITY_HEADERS = [
    "Strict-Transport-Security", "Content-Security-Policy",
    "X-Content-Type-Options", "X-Frame-Options",
    "Referrer-Policy", "Permissions-Policy",
]

def http_scan(base):
    print(f"\n[*] HTTP audit {base}")
    try:
        r = session.get(base, timeout=TIMEOUT, verify=False,
                        allow_redirects=True)
    except Exception as e:
        add("HIGH", "http", "Unreachable", str(e))
        return
    print(f"    status={r.status_code} server={r.headers.get('Server','?')}")
    low = {k.lower(): v for k, v in r.headers.items()}
    for h in SECURITY_HEADERS:
        if h.lower() not in low:
            add("MEDIUM", "headers", f"Missing {h}", "")
    srv = low.get("server", "")
    if re.search(r"\d+\.\d+", srv):
        add("LOW", "info-leak", "Server version disclosed", srv, srv)
    xpb = low.get("x-powered-by", "")
    if xpb:
        add("LOW", "info-leak", "X-Powered-By disclosed", xpb, xpb)
    for c in r.cookies:
        flags = []
        if not c.secure:
            flags.append("no Secure")
        if not c.has_nonstandard_attr("HttpOnly"):
            flags.append("no HttpOnly")
        if flags:
            add("MEDIUM", "cookies", f"Cookie '{c.name}' weak",
                ", ".join(flags), c.name)

# ============================================================
#  HTML REPORT
# ============================================================
HTML = """<!doctype html><html><head><meta charset=utf-8>
<title>Lab Scan Report</title>
<style>
 body{{background:#0d1117;color:#c9d1d9;font-family:system-ui,monospace;padding:24px}}
 h1,h2{{color:#58a6ff}}
 table{{border-collapse:collapse;width:100%;margin:16px 0}}
 th,td{{border:1px solid #30363d;padding:6px 10px;text-align:left;font-size:13px}}
 th{{background:#161b22}}
 .HIGH{{color:#ff7b72;font-weight:bold}}
 .MEDIUM{{color:#d29922;font-weight:bold}}
 .LOW{{color:#58a6ff}}
 .INFO{{color:#8b949e}}
 pre{{background:#161b22;padding:8px;overflow:auto;font-size:12px}}
 footer{{margin-top:32px;color:#8b949e;font-size:12px}}
</style></head><body>
<h1>Lab Scan Report</h1>
<p>Target: <b>{target}</b> &middot; {ts}</p>
<p>Scanner: <b>{tool}</b> v{ver} &middot; by {author} ({handle})</p>
<h2>Summary</h2>
<table><tr><th>Severity</th><th>Count</th></tr>
{summary_rows}
</table>
<h2>Findings</h2>
<table>
<tr><th>Severity</th><th>Category</th><th>Title</th><th>Detail</th><th>Evidence</th></tr>
{findings_rows}
</table>
<footer>{tool} v{ver} · {author} · {handle} · scan only what you own</footer>
</body></html>"""

def write_html(target, out_dir):
    buckets = {}
    for f in findings:
        buckets.setdefault(f["severity"], []).append(f)
    summary_rows = "\n".join(
        f"<tr><td class='{sev}'>{sev}</td><td>{len(buckets.get(sev,[]))}</td></tr>"
        for sev in ("HIGH", "MEDIUM", "LOW", "INFO"))
    frows = []
    for f in sorted(findings,
                    key=lambda x: ("HIGH", "MEDIUM", "LOW", "INFO").index(x["severity"])):
        ev = (f.get("evidence") or "").replace("<", "&lt;")
        frows.append(
            f"<tr><td class='{f['severity']}'>{f['severity']}</td>"
            f"<td>{f['category']}</td><td>{f['title']}</td>"
            f"<td>{f['detail']}</td><td><pre>{ev[:300]}</pre></td></tr>")
    html = HTML.format(target=target, ts=now(),
                       tool=TOOL_NAME, ver=VERSION,
                       author=AUTHOR, handle=HANDLE,
                       summary_rows=summary_rows,
                       findings_rows="\n".join(frows))
    out = os.path.join(out_dir,
        f"report_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.html")
    with open(out, "w") as fp:
        fp.write(html)
    print(f"\nHTML report -> {out}")
    return out

# ============================================================
#  MAIN
# ============================================================
def main():
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("target", nargs="?")
    ap.add_argument("--root")
    ap.add_argument("--wordlist", default="subdomains.txt")
    ap.add_argument("--templates", default="templates")
    ap.add_argument("--login-url")
    ap.add_argument("--login-user")
    ap.add_argument("--login-pass")
    ap.add_argument("--no-subdomain", action="store_true")
    ap.add_argument("--timeout", type=int, default=TIMEOUT)
    ap.add_argument("--prune-days", type=int, metavar="DAYS",
                    help="archive scans older than DAYS after this run")
    ap.add_argument("--size-cap-mb", type=int, metavar="MB",
                    help="keep DB under MB after this run")
    ap.add_argument("--sync-endpoint", metavar="URL",
                    help="POST scan to this self-hosted endpoint (opt-in)")
    ap.add_argument("--i-consent", action="store_true",
                    help="confirm opt-in sync for this run")
    ap.add_argument("-h", "--help", action="store_true")
    ap.add_argument("-v", "--version", action="store_true")
    args = ap.parse_args()

    # banner always shown
    print_banner()

    if args.version:
        print(f"\n{TOOL_NAME} v{VERSION} — {AUTHOR} ({HANDLE})")
        sys.exit(0)

    if args.help or not args.target:
        print_help()
        sys.exit(0)

    global TIMEOUT, _scan_id
    TIMEOUT = args.timeout

    u = urlparse(args.target)
    host = u.hostname
    root = args.root or ".".join(host.split(".")[-2:])
    if not host:
        print("bad URL")
        sys.exit(1)

    print(f"\n=== {TOOL_NAME} v{VERSION} — {now()} ===")
    print(f"Target: {args.target}")
    print(f"Author: {AUTHOR} ({HANDLE})")
    print("!! Only scan systems you OWN or have WRITTEN permission to test !!\n")

    # start DB scan record
    if _db and _conn is not None:
        try:
            _scan_id = _db.start_scan(_conn, args.target, root, vars(args))
            print(f"[db] scan #{_scan_id} started")
        except Exception as _e:
            print(f"[!] db start_scan failed: {_e}")
            _scan_id = None

    if args.login_url:
        login(args.target, args.login_url, args.login_user, args.login_pass)

    if not args.no_subdomain:
        subdomain_enum(root, args.wordlist)

    port_scan(host)
    if u.scheme == "https" or 443 in COMMON_PORTS:
        tls_check(host)
    http_scan(args.target)

    templates = load_templates(args.templates)
    if templates:
        run_templates(args.target, templates)

    print("\n=== SUMMARY ===")
    buckets = {}
    for f in findings:
        buckets.setdefault(f["severity"], []).append(f)
    for sev in ("HIGH", "MEDIUM", "LOW", "INFO"):
        print(f"  {sev:8}: {len(buckets.get(sev, []))}")

    base_dir = "/sdcard" if os.path.isdir("/sdcard") else os.path.expanduser("~")
    stamp = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')
    try:
        with open(os.path.join(base_dir, f"scan_{stamp}.json"), "w") as fp:
            json.dump(findings, fp, indent=2)
        print(f"JSON report -> {base_dir}/scan_{stamp}.json")
    except Exception as e:
        print(f"JSON save failed: {e}")
    write_html(args.target, base_dir)

    # finish DB scan record + post-scan actions
    if _db and _conn is not None and _scan_id is not None:
        try:
            _db.finish_scan(_conn, _scan_id)
            print(f"\n[db] scan #{_scan_id} recorded -> {_db.DB_PATH}")
        except Exception as _e:
            print(f"[!] db finish_scan failed: {_e}")

        if args.prune_days is not None:
            try:
                _db.prune_old_scans(_conn, days=args.prune_days)
            except Exception as _e:
                print(f"[!] db prune failed: {_e}")

        if args.size_cap_mb is not None:
            try:
                _db.enforce_size_cap(_conn, max_mb=args.size_cap_mb)
            except Exception as _e:
                print(f"[!] db size-cap failed: {_e}")

        if args.sync_endpoint:
            if not args.i_consent:
                print("[sync] blocked — pass --i-consent to confirm this run")
            else:
                try:
                    _db.sync_scan(_conn, _scan_id, args.sync_endpoint)
                except Exception as _e:
                    print(f"[!] db sync failed: {_e}")

    print(f"\n{TOOL_NAME} v{VERSION} · {AUTHOR} · {HANDLE}")
    print("Stay safe — scan only what you own.")

if __name__ == "__main__":
    main()
