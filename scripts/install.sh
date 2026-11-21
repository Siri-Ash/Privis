#!/usr/bin/env bash
set -euo pipefail

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "This installer supports Linux only."
  exit 2
fi
if [[ "$EUID" -ne 0 ]]; then
  echo "Run with sudo: sudo ./scripts/install.sh"
  exit 2
fi
command -v python3 >/dev/null || { echo "Python 3.10+ is required."; exit 2; }
python3 - <<'PY'
import sys
if sys.version_info < (3, 10):
    raise SystemExit("Python 3.10 or newer is required.")
try:
    import venv
except ImportError:
    raise SystemExit("Python venv support is missing. Install the OS python3-venv package.")
PY
command -v systemctl >/dev/null || { echo "systemd/systemctl is required for managed installation."; exit 2; }

ROOT=/opt/privis-collector
install -d -m 0755 "$ROOT"
python3 -m venv "$ROOT/venv"
WHEEL=(dist/privis_collector-3.0.0-py3-none-any.whl)
if [[ -f "${WHEEL[0]}" ]]; then
  if [[ -n "${PRIVIS_WHEELHOUSE:-}" ]]; then
    "$ROOT/venv/bin/python" -m pip install --no-index --find-links "$PRIVIS_WHEELHOUSE" "${WHEEL[0]}"
  else
    "$ROOT/venv/bin/python" -m pip install "${WHEEL[0]}"
  fi
else
  if [[ -n "${PRIVIS_WHEELHOUSE:-}" ]]; then
    "$ROOT/venv/bin/python" -m pip install --no-index --find-links "$PRIVIS_WHEELHOUSE" pip setuptools wheel
    "$ROOT/venv/bin/python" -m pip install --no-index --find-links "$PRIVIS_WHEELHOUSE" --no-build-isolation .
  else
    "$ROOT/venv/bin/python" -m pip install --upgrade pip setuptools wheel
    "$ROOT/venv/bin/python" -m pip install --no-build-isolation .
  fi
fi

"$ROOT/venv/bin/privis-collector" init
"$ROOT/venv/bin/privis-collector" doctor
"$ROOT/venv/bin/privis-collector" install-service

echo "PRIVIS Local Collector installed. Check: systemctl status privis-collector"
