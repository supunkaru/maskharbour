#!/usr/bin/env bash
# Install MaskHarbour into .venv on Linux or macOS. Prints a line for each step.
set -euo pipefail
cd "$(dirname "$0")"
python="${PYTHON:-}"
ok() { "$1" -c 'import sys; sys.exit(not (3, 10) <= sys.version_info[:2] <= (3, 13))' 2>/dev/null; }
if [ -z "$python" ]; then
  for p in python3 python3.13 python3.12 python3.11 python3.10; do
    if command -v "$p" >/dev/null && ok "$p"; then python="$p"; break; fi
  done
fi
if [ -z "$python" ]; then
  uv="$(command -v uv || echo "$HOME/.local/bin/uv")"
  if [ -x "$uv" ]; then
    echo "Getting Python 3.12 with uv..."
    "$uv" python install --quiet 3.12
    python="$("$uv" python find 3.12)"
  fi
fi
if [ -z "$python" ] || ! ok "$python"; then
  echo "MaskHarbour needs Python 3.10 to 3.13, and yours is $(python3 --version 2>&1)." >&2
  echo "Install uv, then run this script again:  curl -LsSf https://astral.sh/uv/install.sh | sh" >&2
  exit 1
fi
echo "Using $("$python" --version). Installing packages, this can take a few minutes..."
"$python" -m venv .venv || { echo "On Ubuntu or Kali, first run: sudo apt install python3-venv" >&2; exit 1; }
.venv/bin/pip install --quiet --upgrade pip
.venv/bin/pip install --quiet -e '.[ner,dev]'
echo "Installing the name detection model..."
.venv/bin/pip install --quiet "$(cat model-requirement.txt)"
[ -f config.toml ] || cp config.example.toml config.toml
.venv/bin/maskharbour --config config.toml doctor || true
echo
echo "Start it with:"
echo "  .venv/bin/maskharbour --config config.toml serve"
echo "Then open http://127.0.0.1:8100 and use the setup code it prints."
