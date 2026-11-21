# Privis Collector

**Release:** 3.1.0  
**Scope:** Tier 1 local observability collector

Privis Collector gathers infrastructure, application, network and security signals inside a customer environment. It filters, normalizes, aggregates and allow-lists data locally, then sends approved metadata to the Privis SaaS platform. Raw logs and credentials remain local by default.

## Run directly from source

Python 3.10+ is required. From this folder:

```bash
python -m venv .venv
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install -r requirements.txt
python privis_cli.py --help
python gui.py
```

The GUI's Start button launches the collector from the same source checkout. You do not need to use `python -m`.

Compatibility run command:

```bash
python collector.py --url https://<SAAS_HOST> --id <COLLECTOR_ID> --interval 1
```

For general commands:

```bash
python privis_cli.py init
python privis_cli.py doctor
python privis_cli.py test-connection
python privis_cli.py run
python privis_cli.py verify-egress
```

## Configuration and .env

Copy `.env.example` to `.env` in this project folder for source runs, then set:

```dotenv
PRIVIS_SAAS_BASE_URL=https://<SAAS_HOST>
PRIVIS_COLLECTOR_ID=<COLLECTOR_ID>
PRIVIS_API_KEY=<API_KEY>
PRIVIS_ALLOW_INSECURE_HTTP=false
```

Alternatively run `python privis_cli.py init` or configure through the GUI. The GUI/CLI use the OS-specific protected configuration directory by default. `PRIVIS_CONFIG_FILE` selects an explicit config file and environment variables override values from that file.

**Never commit `.env` or bundle it into the executable.** `.env` contains the API key. Restrict file permissions and distribute credentials separately from the binary.

### HTTP simulation mode

HTTPS is the default. For an isolated, trusted simulation LAN only, set this in `.env`:

```dotenv
PRIVIS_ALLOW_INSECURE_HTTP=true
PRIVIS_SAAS_BASE_URL=http://<SIMULATOR_HOST>:<PORT>
```

The GUI also exposes an explicit “Allow insecure HTTP” option. Loopback HTTP (`localhost`, `127.0.0.1`, `::1`) is permitted for local testing. HTTP sends credentials and telemetry unencrypted; do not use it on public or untrusted networks or in production.

## Build single-file binaries with PyInstaller

Build on each target OS (Windows builds Windows executables, macOS builds macOS binaries, Linux builds Linux binaries):

```bash
python -m pip install -r requirements.txt
python -m pip install 'pyinstaller>=6.10,<7'
python build_binaries.py
```

Outputs are created in `dist/`:

- `Privis-Collector` / `Privis-Collector.exe` — CLI, console enabled
- `Privis-Collector-GUI` / `Privis-Collector-GUI.exe` — desktop GUI, no console window

Keep both binaries in the same folder: the GUI launches the sibling CLI binary when its Start button is used. Place a separately provisioned `.env` beside the binaries only if using an explicit `PRIVIS_CONFIG_FILE` path; otherwise use `privis-collector init`/GUI setup to create the OS-protected configuration. The build script never embeds `.env`.

## Tests

```bash
python -m pip install '.[dev]'
python -m pytest -q
```

See `OPERATIONS.md`, `GUI_GUIDE.md`, `SECURITY.md`, `PRIVACY_AUDIT.md`, `SAAS_CONTRACT.md` and `HACKATHON_READINESS.md` for operational and evaluation details.

## Tier boundary

Privis Collector is Tier 1. SaaS ingestion, fleet dashboards, AIOps, cross-source correlation and recommendations remain Tier 2 responsibilities. The collector uses the agreed `POST /api/v1/telemetry`, `POST /api/v1/heartbeat` and public `GET /health` endpoints. It does not enroll collectors or register sources.
