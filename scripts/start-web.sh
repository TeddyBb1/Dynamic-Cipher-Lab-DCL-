#!/usr/bin/env sh
# Starts the Dynamic Cipher Lab web application on this computer only: http://127.0.0.1:5288
# Usage: scripts/start-web.sh [port]     (SKIP_UI_BUILD=1 to reuse the last UI build)
# Needs the .NET 10 SDK and Node.js 20+. Stop it with Ctrl+C.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
port=${1:-5288}
if [ "${SKIP_UI_BUILD:-0}" != "1" ]; then
  cd "$root/web"
  [ -d node_modules ] || npm ci --no-audit --no-fund
  npm run build
fi
echo "Dynamic Cipher Lab: open http://127.0.0.1:$port in a browser (loopback only)."
exec dotnet run --project "$root/src/DCL.Api" -c Release -- --urls "http://127.0.0.1:$port"
