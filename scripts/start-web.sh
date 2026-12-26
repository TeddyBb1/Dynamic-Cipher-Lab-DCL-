#!/usr/bin/env sh
# Starts the Dynamic Cipher Lab web application on this computer only: http://127.0.0.1:5288
# Usage: scripts/start-web.sh [port]     (SKIP_UI_BUILD=1 to reuse the last UI build)
# Needs the .NET 10 SDK (on PATH or in the per-user folder ~/.dotnet) and Node.js 20.19+. Stop it with Ctrl+C.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
port=${1:-5288}
dotnet=
for d in dotnet "$HOME/.dotnet/dotnet"; do
  if command -v "$d" >/dev/null 2>&1 && "$d" --list-sdks | grep -q '^10\.'; then dotnet=$d; break; fi
done
[ -n "$dotnet" ] || { echo 'The .NET 10 SDK was not found on PATH or in ~/.dotnet.' >&2; exit 1; }
if [ "${SKIP_UI_BUILD:-0}" != "1" ]; then
  cd "$root/web"
  [ -d node_modules ] || npm ci --no-audit --no-fund
  npm run build
fi
"$dotnet" build "$root/src/DCL.Api" -c Release --nologo -v quiet
echo "Dynamic Cipher Lab: open http://127.0.0.1:$port in a browser (loopback only)."
exec "$dotnet" "$root/src/DCL.Api/bin/Release/net10.0/dcl-web.dll" --urls "http://127.0.0.1:$port"
