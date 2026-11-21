"""Customer-friendly local setup and diagnostics for PRIVIS Collector."""
from __future__ import annotations
import os, shutil, subprocess, sys
from pathlib import Path

def default_config_dir() -> Path:
    if os.name == "nt":
        return Path(os.environ.get("PROGRAMDATA") or (Path.home() / "AppData" / "Local")) / "PRIVIS" / "Collector"
    if os.environ.get("XDG_CONFIG_HOME"): return Path(os.environ["XDG_CONFIG_HOME"]) / "privis"
    if os.geteuid() == 0: return Path("/etc/privis")
    return Path.home() / ".config" / "privis"

def default_data_dir() -> Path:
    if os.name == "nt": return Path(os.environ.get("PROGRAMDATA", str(Path.home()))) / "PRIVIS" / "Collector" / "data"
    return Path("/var/lib/privis") if os.geteuid() == 0 else Path.home() / ".local" / "share" / "privis"

def config_path() -> Path:
    override=os.environ.get("PRIVIS_CONFIG_FILE")
    if override: return Path(override).expanduser()
    candidate=default_config_dir()/".env"
    if candidate.exists(): return candidate
    # Source checkout: use .env beside the launch scripts, independent of caller cwd.
    # Frozen one-file builds must never resolve to PyInstaller's temporary extraction dir.
    if not getattr(sys, "frozen", False):
        app_root = Path(__file__).resolve().parent.parent
        project_env = app_root / ".env"
        if project_env.exists(): return project_env
    return Path.cwd()/".env"

def secure_directory(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if os.name != "nt": os.chmod(path, 0o700)

def secure_file(path: Path) -> None:
    if os.name != "nt": os.chmod(path, 0o600)
    else:
        try: subprocess.run(["icacls",str(path),"/inheritance:r","/grant:r","SYSTEM:F","Administrators:F",f"{os.environ.get('USERNAME','Users')}:F"],check=True,capture_output=True,text=True)
        except (OSError,subprocess.CalledProcessError): pass

def _quote(value: str) -> str:
    return '"' + value.replace("\\\\","\\\\\\\\").replace('"','\\"').replace("\\n","") + '"'

def write_config(values: dict[str,str], path: Path, overwrite: bool=False) -> Path:
    secure_directory(path.parent)
    if path.exists() and not overwrite: raise FileExistsError(f"Configuration already exists: {path}. Use --force to replace it.")
    lines=["# PRIVIS Local Collector configuration. Protect this file; it contains a credential."]
    lines.extend(f"PRIVIS_{k.upper()}={_quote(str(v))}" for k,v in values.items())
    tmp=path.with_suffix(path.suffix+".tmp"); tmp.write_text("\n".join(lines)+"\n",encoding="utf-8")
    secure_file(tmp); tmp.replace(path); secure_file(path); return path

def profile_values(profile: str) -> dict[str,str]:
    profiles={
      "server":{"LOG_AUTO_DISCOVERY":"true","DOCKER_LOGS_ENABLED":"false","KUBERNETES_LOGS_ENABLED":"false"},
      "web":{"LOG_AUTO_DISCOVERY":"true","APPLICATION_LOG_GLOB":("C:/inetpub/logs/LogFiles/*/*.log" if os.name == "nt" else "/var/log/nginx/*.log;/var/log/apache2/*.log;/var/log/httpd/*.log"),"DOCKER_LOGS_ENABLED":"false","KUBERNETES_LOGS_ENABLED":"false"},
      "docker":{"LOG_AUTO_DISCOVERY":"true","DOCKER_LOGS_ENABLED":"true","KUBERNETES_LOGS_ENABLED":"false"},
      "kubernetes":{"LOG_AUTO_DISCOVERY":"false","DOCKER_LOGS_ENABLED":"false","KUBERNETES_LOGS_ENABLED":"true"},
      "network":{"LOG_AUTO_DISCOVERY":"false","DOCKER_LOGS_ENABLED":"false","KUBERNETES_LOGS_ENABLED":"false"},
      "all":{"LOG_AUTO_DISCOVERY":"true","DOCKER_LOGS_ENABLED":"true","KUBERNETES_LOGS_ENABLED":"true"}}
    if profile not in profiles: raise ValueError(f"Unknown profile {profile!r}; choose from {', '.join(profiles)}")
    return profiles[profile]

def diagnostics(settings, config_file: Path):
    checks=[("Configuration file",config_file.exists(),str(config_file)),
      ("SaaS base URL",bool(settings.saas_base_url),settings.saas_base_url or "Not configured"),
      ("API key",bool(settings.api_key),"Configured" if settings.api_key else "Not configured"),
      ("SaaS-issued collector ID",bool(settings.effective_collector_id),settings.effective_collector_id or "Not configured")]
    if config_file.exists() and os.name != "nt":
        mode=config_file.stat().st_mode & 0o777
        checks.append(("Credential file permissions", (mode & 0o007)==0 and (mode & 0o020)==0, oct(mode)))
    try: settings.validate_live(); checks.append(("Configuration validation",True,"Valid"))
    except Exception as exc: checks.append(("Configuration validation",False,str(exc)))
    data_dir=settings.queue_path.expanduser().parent
    try:
      secure_directory(data_dir); probe=data_dir/".privis-write-test"; probe.write_text("ok"); probe.unlink()
      checks.append(("Local data directory",True,str(data_dir)))
    except Exception as exc: checks.append(("Local data directory",False,str(exc)))
    for binary,label,needed in [("docker","Docker CLI",settings.docker_logs_enabled),("kubectl","Kubernetes CLI",settings.kubernetes_logs_enabled),("snmpwalk","Net-SNMP snmpwalk",bool(settings.snmp_targets))]:
      if needed:
        found=shutil.which(binary); checks.append((label,bool(found),found or "Enabled but executable not found on PATH"))
    checks.append(("TLS verification",bool(settings.tls_verify),"Certificate verification enabled" if settings.tls_verify else "TLS verification disabled"))
    return checks

def systemd_unit(config_file: Path|None=None) -> str:
    exe=shutil.which("privis-collector") or f"{sys.executable} -m privis_collector.cli"
    cfg=config_file or config_path()
    return f"""[Unit]
Description=PRIVIS Local Observability Collector
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=privis
Group=privis
Environment=PRIVIS_CONFIG_FILE={cfg}
ExecStart={exe} run
Restart=always
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/var/lib/privis /var/log/privis

[Install]
WantedBy=multi-user.target
"""
