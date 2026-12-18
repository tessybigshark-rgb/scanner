#!/usr/bin/env bash
# setup.sh — installs dependencies and prints the banner

AUTHOR="TESSY BIGSHARK"
HANDLE="@Shodan"
TOOL="VULN SCANNER"
VERSION="2.0.0"

banner() {
cat << 'EOF'
 ████████╗███████╗██████╗ ███╗   ███╗██╗   ██╗██╗  ██╗
 ╚══██╔══╝██╔════╝██╔══██╗████╗ ████║██║   ██║╚██╗██╔╝
    ██║   █████╗  ██████╔╝██╔████╔██║██║   ██║ ╚███╔╝
    ██║   ██╔══╝  ██╔══██╗██║╚██╔╝██║██║   ██║ ██╔██╗
    ██║   ███████╗██║  ██║██║ ╚═╝ ██║╚██████╔╝██╔╝ ██╗
    ╚═╝   ╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝ ╚═════╝ ╚═╝  ╚═╝
EOF
}

echo ""
banner
echo "  ┌────────────────────────────────────────────────────┐"
printf "  │  %-48s │\n" "$TOOL"
printf "  │  %-48s │\n" "v$VERSION"
printf "  │  %-48s │\n" "by $AUTHOR"
printf "  │  %-48s │\n" "$HANDLE"
echo "  └────────────────────────────────────────────────────┘"
echo ""
echo "[*] Installing dependencies..."
pip install --upgrade pip >/dev/null 2>&1
pip install -r requirements.txt

echo ""
echo "[*] Verifying..."
python -c "import requests, ssl, socket, json; print('✔ ready')"

echo ""
echo "============================================================"
printf "  %s v%s installed\n" "$TOOL" "$VERSION"
printf "  by %s (%s)\n" "$AUTHOR" "$HANDLE"
echo "============================================================"
echo ""
echo "Next steps:"
echo "  python scanner.py --help"
echo "  python scanner.py https://yourlab.local --root yourlab.local"
echo ""
echo "Legal: only scan systems you OWN or have WRITTEN permission to test."
echo ""
