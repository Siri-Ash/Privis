import json
import typer
import httpx
import time
import threading
from datetime import datetime, timezone
from rich import print
from .config import Settings, load_settings
from .queue import DurableQueue
from .simulator import simulated_events
from .host_metrics import collect_host_event, collect_process_event
from .transmitter import flush_once, send_with_retry
from .extended_sources import collect_service_event, collect_security_event, collect_collector_health_event
from .client import SaaSAPIError
from .adapters import LocalState, DatagramAggregator, collect_snmp_summary, collect_tcp_connectivity, _event
from .client import SaaSClient
from .security import EncryptedLogArchive
from .log_pipeline import collect_file_logs, collect_docker_logs, collect_kubernetes_logs, source_health_event, discover_default_log_patterns
from pathlib import Path
import os
from .onboarding import default_config_dir, default_data_dir, config_path, profile_values, write_config, diagnostics, systemd_unit

app = typer.Typer(help="PRIVIS outbound local collector — sends approved telemetry to the external SaaS")


@app.command()
def init(
    base_url: str = typer.Option("", "--base-url", help="PRIVIS SaaS ingest base URL"),
    api_key: str = typer.Option("", "--api-key", "--key", help="Collector API key (prefer hidden prompt; command-line values may be visible in process listings)"),
    collector_id: str = typer.Option("", "--id", "--collector-id", help="SaaS-issued collector ID from dashboard provisioning"),
    profile: str = typer.Option("server", "--profile", help="server, web, docker, kubernetes, network or all"),
    config_file: str = typer.Option("", "--config-file", help="Optional protected config file path"),
    force: bool = typer.Option(False, "--force", help="Replace existing configuration"),
):
    """Guided first-time setup. Saves credentials in a protected local config file."""
    path = Path(config_file).expanduser() if config_file else Path(os.environ.get("PRIVIS_CONFIG_FILE", str(default_config_dir() / ".env"))).expanduser()
    base_url = base_url or os.environ.get("PRIVIS_DEFAULT_BASE_URL", "") or typer.prompt("PRIVIS SaaS base URL (provided by your administrator)")
    api_key = api_key or os.environ.get("PRIVIS_API_KEY") or typer.prompt("Collector API key (input hidden)", hide_input=True)
    collector_id = collector_id or typer.prompt("SaaS-issued collector ID (from PRIVIS dashboard provisioning)")
    from urllib.parse import urlsplit
    parsed_url = urlsplit(base_url)
    loopback_http = parsed_url.scheme == "http" and parsed_url.hostname in {"localhost", "127.0.0.1", "::1"}
    if not base_url.startswith("https://") and not (loopback_http or (base_url.startswith("http://") and os.environ.get("PRIVIS_ALLOW_INSECURE_HTTP") == "true")):
        raise typer.BadParameter("Use an HTTPS base URL. HTTP is permitted only for isolated LAN testing with explicit PRIVIS_ALLOW_INSECURE_HTTP=true.")
    values = {"SAAS_BASE_URL": base_url.rstrip("/"), "API_KEY": api_key.strip(),
              "COLLECTOR_ID": collector_id.strip(), "QUEUE_PATH": str(default_data_dir() / "collector_queue.sqlite3"), "LOCAL_LOG_ARCHIVE_PATH": str(default_data_dir() / "encrypted-logs")}
    values.update(profile_values(profile))
    saved = write_config(values, path, overwrite=force)
    print(f"[green]Configuration saved:[/green] {saved}")
    print("Credential value was not displayed. Keep this file restricted to the collector service account.")
    print("Next: privis-collector doctor")
    print("Use the collector ID and API key issued together by PRIVIS dashboard provisioning. No enrollment or source-registration API call is required.")

@app.command()
def doctor():
    """Check configuration, local permissions and optional source prerequisites."""
    settings = load_settings()
    checks = diagnostics(settings, config_path())
    failures = 0
    for name, ok, detail in checks:
        print(f"[{'green' if ok else 'red'}]{'PASS' if ok else 'CHECK'}[/] {name}: {detail}")
        failures += not ok
    print(f"\\n{len(checks)-failures}/{len(checks)} checks passed.")
    if failures: raise typer.Exit(code=1)

@app.command("test-connection")
def test_connection():
    """Test DNS/TLS/HTTP reachability of the configured SaaS health endpoint."""
    settings = load_settings()
    settings.validate_live()
    try:
        with httpx.Client(base_url=settings.saas_base_url, timeout=settings.request_timeout_seconds,
                          verify=settings.tls_verify, headers={"User-Agent": "PRIVIS-Local-Collector/3.1.0"}) as client:
            response = client.get("/health")
        if response.status_code in (401, 403):
            print(f"[red]The public /health endpoint unexpectedly requires authentication (HTTP {response.status_code}); this check does not send an API key.[/red]")
            raise typer.Exit(code=2)
        if response.status_code == 404:
            print("[yellow]Network and TLS succeeded, but /health is not exposed by this SaaS deployment; API-key validity is not confirmed.[/yellow]")
            return
        if response.status_code >= 500:
            print(f"[red]SaaS health endpoint returned HTTP {response.status_code}.[/red]")
            raise typer.Exit(code=2)
        print(f"[green]SaaS endpoint reachable; HTTP {response.status_code}.[/green]")
    except (httpx.TimeoutException, httpx.NetworkError, httpx.TransportError) as exc:
        print(f"[red]Connection failed: {exc}[/red]")
        raise typer.Exit(code=2)

@app.command("install-service")
def install_service(start: bool = typer.Option(True, "--start/--no-start")):
    """Install and optionally start the Linux systemd service (run as root)."""
    if os.name == "nt":
        print("[red]Use the supplied Windows service installation script on Windows.[/red]")
        raise typer.Exit(code=2)
    if os.geteuid() != 0:
        print("[red]Run this command with sudo.[/red]")
        raise typer.Exit(code=2)
    cfg = config_path()
    if not cfg.exists():
        print("[red]Run privis-collector init first.[/red]")
        raise typer.Exit(code=2)
    import pwd, grp
    try: pwd.getpwnam("privis")
    except KeyError:
        import subprocess
        subprocess.run(["useradd", "--system", "--home-dir", "/var/lib/privis", "--no-create-home", "--shell", "/usr/sbin/nologin", "privis"], check=True)
    from .onboarding import secure_directory, secure_file
    secure_directory(Path("/var/lib/privis")); secure_directory(Path("/var/log/privis"))
    import shutil
    shutil.chown("/var/lib/privis", user="privis", group="privis")
    shutil.chown("/var/log/privis", user="privis", group="privis")
    # Service account must be able to read the credential file.
    shutil.chown(cfg.parent, user="root", group="privis"); os.chmod(cfg.parent, 0o750)
    shutil.chown(cfg, user="root", group="privis"); os.chmod(cfg, 0o640)
    unit_path = Path("/etc/systemd/system/privis-collector.service")
    unit_path.write_text(systemd_unit(cfg), encoding="utf-8")
    import subprocess
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "privis-collector"], check=True)
    if start: subprocess.run(["systemctl", "restart", "privis-collector"], check=True)
    print(f"[green]systemd service installed: {unit_path}[/green]")
    print("Check: systemctl status privis-collector")

@app.command("uninstall-service")
def uninstall_service():
    """Stop and remove the Linux systemd unit without deleting local data or credentials."""
    if os.name == "nt" or os.geteuid() != 0:
        print("[red]Run this Linux command as root.[/red]"); raise typer.Exit(code=2)
    import subprocess
    subprocess.run(["systemctl", "disable", "--now", "privis-collector"], check=False)
    Path("/etc/systemd/system/privis-collector.service").unlink(missing_ok=True)
    subprocess.run(["systemctl", "daemon-reload"], check=False)
    print("[green]Service removed. Configuration, queue and local archives were preserved.[/green]")

def setup():
    settings = load_settings()
    return settings, DurableQueue(settings.queue_path)

@app.command()
def configure_check():
    """Validate required SaaS URL, API key and SaaS-issued collector ID without making a network request."""
    settings, _ = setup()
    settings.validate_live()
    print("[green]Configuration valid.[/green] No network request was made.")
    print({"base_url": settings.saas_base_url, "telemetry_path": settings.telemetry_path, "collector_id": settings.effective_collector_id, "tls_verify": settings.tls_verify})
    if settings.saas_base_url.lower().startswith("http://"):
        print("[bold red]WARNING: INSECURE HTTP TEST MODE. API key and telemetry are unencrypted on the network. Use only on a trusted, isolated LAN; switch back to HTTPS afterward.[/bold red]")

@app.command()
def simulate(count: int = typer.Option(3, min=1, max=1000)):
    """Create privacy-filtered sample events and persist them in the local outbox."""
    _, queue = setup()
    events = simulated_events(count)
    for event in events:
        queue.enqueue(event)
    print(f"[green]Queued {len(events)} simulated events.[/green] Pending total: {queue.count()}. No network request made.")

@app.command()
def collect(sample_seconds: float = typer.Option(1.0, min=0.1, max=30.0)):
    """Collect one real host CPU, memory, disk and network sample into the local queue."""
    settings, queue = setup()
    event = collect_host_event(sample_seconds=sample_seconds, include_gpu=settings.gpu_enabled)
    queue.enqueue(event)
    print("[green]Collected real host metrics and queued one event.[/green]")
    print(json.dumps(event.model_dump(mode="json"), indent=2, ensure_ascii=False))
    print(f"Pending total: {queue.count()}. No network request made.")


@app.command("collect-sources")
def collect_sources():
    """Run one pass of all configured local non-host adapters and queue summaries."""
    settings, queue = setup()
    state = LocalState(settings.queue_path)
    archive = EncryptedLogArchive(settings.local_log_archive_path, settings.queue_path.with_name("collector_master.key"), settings.local_log_archive_retention_days, settings.local_log_archive_max_bytes) if settings.local_log_archive_enabled else None
    events = [collect_process_event(), collect_service_event(settings.critical_services), collect_security_event(state), collect_collector_health_event()]
    patterns = settings.application_log_glob
    if settings.log_auto_discovery:
        discovered = discover_default_log_patterns()
        patterns = ";".join(x for x in (patterns, discovered) if x)
    app_event = collect_file_logs(state, patterns, archive=archive)
    if app_event: events.append(app_event)
    docker_event = collect_docker_logs(state, settings.docker_logs_enabled, settings.container_max_sources)
    if docker_event: events.append(docker_event)
    k8s_event = collect_kubernetes_logs(state, settings.kubernetes_logs_enabled, settings.container_max_sources)
    if k8s_event: events.append(k8s_event)
    events.append(source_health_event(state, patterns))
    snmp_event = collect_snmp_summary(settings.snmp_targets, settings.snmp_community)
    if snmp_event: events.append(snmp_event)
    for event in events:
        queue.enqueue(event)
        print(f"[green]Queued {event.source_id} ({event.event_category})[/green]")
    print(f"Queued {len(events)} source summaries. Pending total: {queue.count()}. No network request made.")


@app.command("verify-egress")
def verify_egress():
    """Verify integrity of the local egress audit chain."""
    settings, queue = setup()
    valid, checked, error = queue.verify_audit_chain()
    if valid:
        print(f"[green]Egress audit chain valid: {checked} records verified.[/green]")
    else:
        print(f"[bold red]Egress audit verification failed after {checked} records: {error}[/bold red]")
        raise typer.Exit(code=2)


@app.command()
def run(
    base_url_override: str = typer.Option("", "--url", help="Override configured SaaS base URL"),
    collector_id_override: str = typer.Option("", "--id", help="SaaS-issued collector ID"),
    api_key_override: str = typer.Option("", "--key", help="API key override; visible in process listings, prefer privis-collector init"),
    interval_override: float = typer.Option(0.0, "--interval", min=0.0, max=300.0, help="Collection/delivery interval in seconds (minimum 1 when supplied)"),
    sample_interval: float = typer.Option(5.0, min=1.0, max=300.0, help="Host metrics interval in seconds"),
    flush_interval: float = typer.Option(2.0, min=1.0, max=3600.0, help="Maximum normal delivery interval in seconds"),
    sample_window: float = typer.Option(1.0, min=0.1, max=30.0, help="CPU/network measurement window"),
    process_interval: float = typer.Option(10.0, min=2.0, max=3600.0, help="Aggregate process metrics interval"),
    extended_interval: float = typer.Option(10.0, min=5.0, max=3600.0, help="Service/security/application summary interval"),
):
    """Run independent collection and delivery workers concurrently."""
    settings, queue = setup()
    updates = {}
    if base_url_override: updates["saas_base_url"] = base_url_override.rstrip("/")
    if collector_id_override: updates["collector_id"] = collector_id_override
    if api_key_override: updates["api_key"] = api_key_override
    if interval_override:
        if interval_override < 1.0:
            raise typer.BadParameter("--interval must be at least 1 second")
        sample_interval = interval_override
        flush_interval = min(flush_interval, interval_override)
        extended_interval = max(5.0, interval_override)
    if updates:
        settings = settings.model_copy(update=updates)
    settings.validate_live()
    if api_key_override:
        print("[yellow]Security warning: --key may be visible in process listings and shell history. Prefer stored protected config.[/yellow]")
    stop = threading.Event()
    send_now = threading.Event()
    adapter_state = LocalState(settings.queue_path)
    log_archive = EncryptedLogArchive(settings.local_log_archive_path, settings.queue_path.with_name("collector_master.key"), settings.local_log_archive_retention_days, settings.local_log_archive_max_bytes) if settings.local_log_archive_enabled else None
    datagram_adapters = []
    for kind, bind_host, bind_port in (("syslog", settings.syslog_bind_host, settings.syslog_bind_port), ("netflow", settings.netflow_bind_host, settings.netflow_bind_port)):
        if bind_host:
            try:
                receiver = DatagramAggregator(bind_host, bind_port, kind)
                receiver.start(); datagram_adapters.append(receiver)
                print(f"[green]{kind} receiver listening on {bind_host}:{bind_port}[/green]")
            except OSError as exc:
                print(f"[bold red]{kind} receiver could not start: {exc}[/bold red]")
    print("[bold green]PRIVIS concurrent collector started.[/bold green]")
    print(
        f"Host metrics: {sample_interval:g}s | Process summary: {process_interval:g}s | "
        f"Delivery check: {flush_interval:g}s. Each runs independently. Press Ctrl+C to stop."
    )

    def source_worker(name, interval, collect_fn):
        while not stop.is_set():
            started = time.monotonic()
            try:
                event = collect_fn()
                queue.enqueue(event)
                print(
                    f"[cyan]{event.event_time.isoformat()}[/cyan] "
                    f"{name}: {event.source_id} | severity={event.severity} | queued={queue.count()}"
                )
                if event.severity in {"critical", "high"}:
                    send_now.set()
            except Exception as exc:
                print(f"[bold red]{name} adapter error (other workers continue): {exc}[/bold red]")
            stop.wait(max(0.0, interval - (time.monotonic() - started)))

    def host_collector():
        return collect_host_event(sample_seconds=sample_window, include_gpu=settings.gpu_enabled)

    def delivery_worker():
        while not stop.is_set():
            send_now.wait(timeout=flush_interval)
            send_now.clear()
            if stop.is_set():
                break
            if queue.pending_count() == 0:
                continue
            try:
                send_with_retry(settings, queue)
            except SaaSAPIError as exc:
                print(f"[bold red]SaaS delivery error (events retained locally): HTTP {exc.status_code}: {exc}[/bold red]")
            except (httpx.TimeoutException, httpx.NetworkError) as exc:
                print(f"[bold red]SaaS unavailable; collection continues and events remain queued: {exc}[/bold red]")
            except Exception as exc:
                print(f"[bold red]Delivery worker error; queued events retained: {exc}[/bold red]")

    def extended_collector():
        events = [collect_service_event(settings.critical_services), collect_security_event(adapter_state), collect_collector_health_event()]
        patterns = settings.application_log_glob
        if settings.log_auto_discovery:
            discovered = discover_default_log_patterns()
            patterns = ";".join(x for x in (patterns, discovered) if x)
        app_event = collect_file_logs(adapter_state, patterns, archive=log_archive)
        if app_event is not None: events.append(app_event)
        docker_event = collect_docker_logs(adapter_state, settings.docker_logs_enabled, settings.container_max_sources)
        if docker_event is not None: events.append(docker_event)
        k8s_event = collect_kubernetes_logs(adapter_state, settings.kubernetes_logs_enabled, settings.container_max_sources)
        if k8s_event is not None: events.append(k8s_event)
        events.append(source_health_event(adapter_state, patterns))
        snmp_event = collect_snmp_summary(settings.snmp_targets, settings.snmp_community)
        if snmp_event is not None: events.append(snmp_event)
        tcp_event = collect_tcp_connectivity(settings.tcp_probe_targets, settings.tcp_probe_timeout_seconds)
        if tcp_event is not None: events.append(tcp_event)
        for receiver in datagram_adapters:
            counts = receiver.snapshot()
            if not counts: continue
            if receiver.kind == "syslog":
                auth = counts.get("syslog_auth_failure_count", 0)
                events.append(_event("syslog_summary", "security" if auth else "application", counts, "high" if auth >= 10 else "medium" if auth >= 3 else "low", "Syslog records summarized locally; raw messages and sender addresses are not exported"))
            else:
                events.append(_event("netflow_summary", "network", counts, "low", "NetFlow v5 flow counters aggregated locally; flow tuples and addresses are not exported"))
        return events

    def extended_worker():
        while not stop.is_set():
            started = time.monotonic()
            try:
                for event in extended_collector():
                    queue.enqueue(event)
                    print(f"[magenta]{event.event_time.isoformat()}[/magenta] extended: {event.source_id} | severity={event.severity} | queued={queue.count()}")
                    if event.severity in {"critical", "high"}:
                        send_now.set()
            except Exception as exc:
                print(f"[bold red]Extended source adapter error: {exc}[/bold red]")
            stop.wait(max(0.0, extended_interval - (time.monotonic() - started)))

    def heartbeat_worker():
        while not stop.is_set():
            if settings.heartbeat_enabled:
                proc = __import__("psutil").Process()
                try:
                    body = {"collector_id": settings.effective_collector_id, "collector_status": "healthy",
                            "collector_cpu_usage": round(float(proc.cpu_percent(interval=0.1)), 1),
                            "collector_memory_usage": round(float(proc.memory_info().rss / max(1, __import__("psutil").virtual_memory().total) * 100), 2)}
                    client = SaaSClient(settings)
                    try:
                        ack = client.send_heartbeat(body)
                        if ack.get("status") != "acknowledged":
                            raise RuntimeError("Unexpected heartbeat acknowledgement; expected status=acknowledged")
                        print(f"[green]Heartbeat acknowledged: {ack.get('status')}[/green]")
                    finally: client.close()
                except Exception as exc:
                    print(f"[yellow]Heartbeat unavailable; telemetry collection continues: {exc}[/yellow]")
            stop.wait(settings.heartbeat_interval_seconds)

    workers = [
        threading.Thread(target=source_worker, args=("host", sample_interval, host_collector), daemon=True),
        threading.Thread(target=source_worker, args=("process", process_interval, collect_process_event), daemon=True),
        threading.Thread(target=extended_worker, name="extended-sources", daemon=True),
        threading.Thread(target=delivery_worker, name="saas-delivery", daemon=True),
        threading.Thread(target=heartbeat_worker, name="collector-heartbeat", daemon=True),
    ]
    for worker in workers:
        worker.start()
    try:
        while any(worker.is_alive() for worker in workers):
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\n[yellow]Stopping collector workers...[/yellow]")
        stop.set()
        send_now.set()
        for worker in workers:
            worker.join(timeout=5)
        for receiver in datagram_adapters:
            receiver.close()
        print("[yellow]Collector stopped. Unacknowledged events remain in the local queue.[/yellow]")


@app.command("show-queue")
def show_queue(limit: int = typer.Option(20, min=1, max=1000)):
    _, queue = setup()
    print(json.dumps({"events": [body for _, body in queue.pending(limit)]}, indent=2, ensure_ascii=False))
    print(f"Pending events: {queue.pending_count()} | Permanently rejected (retained locally): {queue.rejected_count()}")


@app.command("show-rejected")
def show_rejected(limit: int = typer.Option(50, min=1, max=1000)):
    """Inspect permanently rejected events retained locally; they are not auto-retried."""
    _, queue = setup()
    items = queue.rejected(limit)
    print(json.dumps({"rejected_events": items}, indent=2, ensure_ascii=False))
    print(f"Rejected events retained locally: {queue.rejected_count()}")

@app.command("retry-rejected")
def retry_rejected(payload_id: str = typer.Argument(..., help="Exact payload UUID shown by show-rejected")):
    """Manually requeue one rejected event after its cause has been corrected."""
    _, queue = setup()
    if not queue.retry_rejected(payload_id):
        print(f"[yellow]No rejected event found for payload_id={payload_id}.[/yellow]")
        raise typer.Exit(code=1)
    print(f"[green]Requeued {payload_id}. It will be retried by the delivery worker.[/green]")


@app.command()
def send(dry_run: bool = typer.Option(False, "--dry-run"), all_batches: bool = typer.Option(False, "--all", help="Keep sending batches until the queue is empty")):
    """Send queued telemetry to SaaS. Uses retries; only acknowledged events are removed."""
    settings, queue = setup()
    if dry_run:
        flush_once(settings, queue, dry_run=True)
        return
    settings.validate_live()
    try:
        while True:
            result = send_with_retry(settings, queue)
            if not all_batches or result.get("remaining", 0) == 0 or result.get("accepted", 0) + result.get("duplicates", 0) == 0:
                break
    except SaaSAPIError as exc:
        print(f"[bold red]Telemetry request failed: HTTP {exc.status_code}[/bold red] {exc}")
        if exc.status_code == 404:
            print("[yellow]The SaaS server was reached, but it has no route at the configured telemetry path.")
            print(f"Current path: {settings.telemetry_path}")
            print("Ask the SaaS team for the exact telemetry POST path, then set PRIVIS_TELEMETRY_PATH in .env. No queued events were deleted.[/yellow]")
        elif exc.status_code in (401, 403):
            print("[yellow]Check that the API key is valid, active, and authorized for this collector.[/yellow]")
        raise typer.Exit(code=1)
    except (httpx.TimeoutException, httpx.NetworkError) as exc:
        print(f"[bold red]Could not reach SaaS: {exc}[/bold red]")
        print("Check the SaaS host/port, firewall, Wi-Fi client isolation, and server bind address.")
        raise typer.Exit(code=1)

@app.command("show-egress")
def show_egress(limit: int = typer.Option(50, min=1, max=1000)):
    """Show exact sanitized payloads recorded before SaaS transmission."""
    _, queue = setup()
    print(json.dumps(queue.audit_rows(limit), indent=2, ensure_ascii=False))

@app.command()
def status():
    settings, queue = setup()
    print({"saas_base_url": settings.saas_base_url or "(not configured)",
        "collector_id": settings.effective_collector_id or "(not configured)", "telemetry_path": settings.telemetry_path, "api_key": "[configured]" if settings.api_key else "(not configured)",
        "queue_path": str(settings.queue_path), "pending_events": queue.pending_count(), "rejected_events": queue.rejected_count(), "total_retained_events": queue.count(), "egress_audit_records": queue.audit_count(),
        "max_events_per_request": settings.max_events_per_request, "max_request_bytes": settings.max_request_bytes,
        "application_log_adapter": bool(settings.application_log_glob or settings.log_auto_discovery), "log_auto_discovery": settings.log_auto_discovery, "docker_logs_enabled": settings.docker_logs_enabled, "kubernetes_logs_enabled": settings.kubernetes_logs_enabled, "encrypted_local_log_archive": settings.local_log_archive_enabled, "local_log_archive_path": str(settings.local_log_archive_path) if settings.local_log_archive_enabled else "disabled", "syslog_listener": f"{settings.syslog_bind_host}:{settings.syslog_bind_port}" if settings.syslog_bind_host else "disabled",
        "netflow_v5_listener": f"{settings.netflow_bind_host}:{settings.netflow_bind_port}" if settings.netflow_bind_host else "disabled",
        "snmp_targets_configured": len([x for x in settings.snmp_targets.split(",") if x.strip()]), "tcp_probe_targets_configured": len([x for x in settings.tcp_probe_targets.split(",") if x.strip()]),
        "critical_services_configured": len([x for x in settings.critical_services.split(",") if x.strip()]), "heartbeat_enabled": settings.heartbeat_enabled, "heartbeat_path": settings.heartbeat_path, "heartbeat_interval_seconds": settings.heartbeat_interval_seconds, "gpu_enabled": settings.gpu_enabled})

if __name__ == "__main__":
    app()
