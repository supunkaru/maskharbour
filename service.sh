#!/usr/bin/env bash
# Start MaskHarbour by itself whenever this computer starts (Linux with systemd).
# Usage: sudo ./service.sh [options for "maskharbour serve"], or sudo ./service.sh --remove
# Example: sudo ./service.sh --host 0.0.0.0 --tls-cert cert.pem --tls-key key.pem
set -euo pipefail
cd "$(dirname "$0")"
here="$(pwd)"
unit=/etc/systemd/system/maskharbour.service
[ "$(id -u)" = 0 ] || { echo "Run it with sudo." >&2; exit 1; }
if [ "${1:-}" = "--remove" ]; then
  systemctl disable --now maskharbour 2>/dev/null || true
  rm -f "$unit"; systemctl daemon-reload
  echo "Removed. Your data is still there."; exit 0
fi
user="${SUDO_USER:-}"
[ -n "$user" ] && [ "$user" != root ] || { echo "Run it with sudo from your normal account, not as root." >&2; exit 1; }
[ -x .venv/bin/maskharbour ] || { echo "Run ./setup.sh first." >&2; exit 1; }
args=""
for a in "$@"; do
  [ -f "$a" ] && a="$(realpath "$a")"
  a="${a//%/%%}"; args="$args \"${a//\"/}\""
done
cat > "$unit" <<UNIT
[Unit]
Description=MaskHarbour
After=network-online.target ollama.service
Wants=network-online.target

[Service]
User=$user
WorkingDirectory="$here"
ExecStart="$here/.venv/bin/maskharbour" --config "$here/config.toml" serve$args
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full

[Install]
WantedBy=multi-user.target
UNIT
sed -i 's/^WorkingDirectory="\(.*\)"$/WorkingDirectory=\1/' "$unit"
systemctl daemon-reload
systemctl enable maskharbour >/dev/null 2>&1
systemctl restart maskharbour
sleep 4
if systemctl is-active --quiet maskharbour; then
  echo "MaskHarbour is running and will start with this computer."
  echo "Messages and the setup code:  journalctl -u maskharbour -n 30"
else
  echo "It did not start. The reason is in:  journalctl -u maskharbour -n 30" >&2; exit 1
fi
