$ErrorActionPreference = 'Stop'
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip setuptools wheel
python -m pip install --no-build-isolation .
privis-collector init
privis-collector doctor
privis-collector test-connection
