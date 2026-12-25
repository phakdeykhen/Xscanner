#!/bin/sh
# Local demo: runs a full Xscanner scan of 127.0.0.1 using the FAKE scanners in
# tests/fake_tool.py (no real tools needed, no network traffic) and opens the report.
# The findings are made-up sample data.
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
for b in nmap masscan gvm-cli nuclei nikto wpscan sqlmap ffuf gobuster dirsearch dirbuster; do
  printf '#!/bin/sh\nexec python3 "%s/tests/fake_tool.py" %s "$@"\n' "$ROOT" "$b" > "$TMP/$b"
  chmod +x "$TMP/$b"
done
cd "$ROOT"
PATH="$TMP:$PATH" GVM_PASSWORD=demo python3 -m xscanner scan 127.0.0.1 \
  -p full --intrusive --scope 127.0.0.1 -o "$ROOT/results-demo" || true
rm -rf "$TMP"
REPORT="$(ls -td "$ROOT"/results-demo/*/ | head -1)report.html"
echo "Opening $REPORT"
open "$REPORT"
