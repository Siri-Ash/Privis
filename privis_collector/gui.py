"""Optional cross-platform Tk desktop UI for PRIVIS Local Collector.

This module is additive: it does not alter the collector engine or SaaS contract.
Run with: python -m privis_collector.gui
"""
from __future__ import annotations

import os
import json
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import ttk, messagebox
from pathlib import Path

import httpx

from .config import load_settings
from .onboarding import config_path, default_config_dir, profile_values, write_config
from .queue import DurableQueue


APP_TITLE = "Privis Collector"
APP_VERSION = "3.1.0 + Desktop UI"
PROFILES = ("server", "web", "docker", "kubernetes", "network", "all")


class CollectorDesktopApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1040x720")
        self.minsize(850, 600)
        self.configure(bg="#f4f6fa")
        self.collector_process: subprocess.Popen | None = None
        self.process_log_handle = None
        self._build_style()
        self._build_header()
        self._build_tabs()
        self.refresh_dashboard()
        self.after(2500, self._periodic_refresh)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _build_style(self) -> None:
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("TFrame", background="#f4f6fa")
        style.configure("Card.TFrame", background="#ffffff", relief="flat")
        style.configure("TLabel", background="#f4f6fa", foreground="#172033", font=("Segoe UI", 10))
        style.configure("Title.TLabel", font=("Segoe UI", 20, "bold"), foreground="#14213d")
        style.configure("Muted.TLabel", foreground="#68748a", font=("Segoe UI", 9))
        style.configure("CardValue.TLabel", background="#ffffff", font=("Segoe UI", 22, "bold"), foreground="#14213d")
        style.configure("CardName.TLabel", background="#ffffff", foreground="#68748a", font=("Segoe UI", 9))
        style.configure("TButton", font=("Segoe UI", 10), padding=(12, 7))
        style.configure("Accent.TButton", background="#2457d6", foreground="#ffffff")
        style.map("Accent.TButton", background=[("active", "#1745b5")])
        style.configure("TNotebook", background="#f4f6fa", borderwidth=0)
        style.configure("TNotebook.Tab", padding=(16, 9), font=("Segoe UI", 10))
        style.configure("TLabelframe", background="#ffffff", padding=14)
        style.configure("TLabelframe.Label", background="#ffffff", font=("Segoe UI", 10, "bold"))
        style.configure("TEntry", padding=7)
        style.configure("TCombobox", padding=6)

    def _build_header(self) -> None:
        header = ttk.Frame(self, padding=(26, 20, 26, 12))
        header.pack(fill="x")
        left = ttk.Frame(header)
        left.pack(side="left", fill="x", expand=True)
        ttk.Label(left, text="PRIVIS", style="Title.TLabel").pack(anchor="w")
        ttk.Label(left, text="LOCAL OBSERVABILITY COLLECTOR  ·  DESKTOP CONTROL PANEL", style="Muted.TLabel").pack(anchor="w", pady=(2, 0))
        ttk.Label(header, text=APP_VERSION, style="Muted.TLabel").pack(side="right", anchor="e")

    def _build_tabs(self) -> None:
        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True, padx=24, pady=(4, 22))
        self.dashboard_tab = ttk.Frame(self.tabs, padding=18)
        self.setup_tab = ttk.Frame(self.tabs, padding=18)
        self.sources_tab = ttk.Frame(self.tabs, padding=18)
        self.diagnostics_tab = ttk.Frame(self.tabs, padding=18)
        self.egress_tab = ttk.Frame(self.tabs, padding=18)
        self.tabs.add(self.dashboard_tab, text="Overview")
        self.tabs.add(self.setup_tab, text="Connection & Setup")
        self.tabs.add(self.sources_tab, text="Collection Profile")
        self.tabs.add(self.diagnostics_tab, text="Diagnostics")
        self.tabs.add(self.egress_tab, text="Egress proof")
        self._build_dashboard()
        self._build_setup()
        self._build_sources()
        self._build_diagnostics()
        self._build_egress()

    def _card(self, parent, title: str, variable: tk.StringVar):
        frame = ttk.Frame(parent, style="Card.TFrame", padding=(17, 14))
        ttk.Label(frame, text=title, style="CardName.TLabel").pack(anchor="w")
        ttk.Label(frame, textvariable=variable, style="CardValue.TLabel").pack(anchor="w", pady=(8, 0))
        return frame

    def _build_dashboard(self) -> None:
        ttk.Label(self.dashboard_tab, text="Collector overview", style="Title.TLabel").pack(anchor="w")
        ttk.Label(self.dashboard_tab, text="Local collector state and delivery queue. Values are read from the local installation.", style="Muted.TLabel").pack(anchor="w", pady=(4, 18))
        self.status_var = tk.StringVar(value="Not configured")
        self.pending_var = tk.StringVar(value="—")
        self.rejected_var = tk.StringVar(value="—")
        self.identity_var = tk.StringVar(value="Not configured")
        cards = ttk.Frame(self.dashboard_tab)
        cards.pack(fill="x")
        for i, (name, var) in enumerate((("Configuration", self.status_var), ("Pending events", self.pending_var), ("Rejected events", self.rejected_var), ("Collector ID", self.identity_var))):
            card = self._card(cards, name, var)
            card.grid(row=i // 2, column=i % 2, sticky="nsew", padx=(0 if i % 2 == 0 else 8, 8 if i % 2 == 0 else 0), pady=6)
        cards.columnconfigure(0, weight=1)
        cards.columnconfigure(1, weight=1)
        actions = ttk.LabelFrame(self.dashboard_tab, text="Collector process", padding=16)
        actions.pack(fill="x", pady=(20, 0))
        self.process_var = tk.StringVar(value="Not started from this desktop session")
        ttk.Label(actions, textvariable=self.process_var).pack(side="left", fill="x", expand=True)
        self.start_button = ttk.Button(actions, text="Start collector", style="Accent.TButton", command=self.start_collector)
        self.start_button.pack(side="right", padx=(8, 0))
        self.stop_button = ttk.Button(actions, text="Stop", command=self.stop_collector, state="disabled")
        self.stop_button.pack(side="right")
        ttk.Button(self.dashboard_tab, text="Refresh status", command=self.refresh_dashboard).pack(anchor="e", pady=(14, 0))
        ttk.Label(self.dashboard_tab, text="Closing this window does not stop an OS-installed background service. The Start button runs a foreground collector process managed by this window.", style="Muted.TLabel", wraplength=850).pack(anchor="w", pady=(16, 0))

    def _field(self, parent, label: str, variable: tk.StringVar, row: int, show: str | None = None):
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", padx=(0, 14), pady=8)
        entry = ttk.Entry(parent, textvariable=variable, width=70, show=show)
        entry.grid(row=row, column=1, sticky="ew", pady=8)
        return entry

    def _build_setup(self) -> None:
        ttk.Label(self.setup_tab, text="Connect this collector", style="Title.TLabel").pack(anchor="w")
        ttk.Label(self.setup_tab, text="Enter the values provisioned by your PRIVIS SaaS dashboard. The API key is stored only in the protected local configuration file.", style="Muted.TLabel", wraplength=850).pack(anchor="w", pady=(4, 16))
        form = ttk.LabelFrame(self.setup_tab, text="SaaS connection", padding=16)
        form.pack(fill="x")
        form.columnconfigure(1, weight=1)
        self.url_var = tk.StringVar(value="https://")
        self.id_var = tk.StringVar()
        self.key_var = tk.StringVar()
        self.allow_http_var = tk.BooleanVar(value=False)
        self._field(form, "SaaS base URL", self.url_var, 0)
        self._field(form, "Collector ID", self.id_var, 1)
        self._field(form, "API key", self.key_var, 2, show="•")
        self.config_path_var = tk.StringVar(value=str(config_path()))
        ttk.Label(form, text="Configuration file").grid(row=3, column=0, sticky="w", padx=(0, 14), pady=8)
        ttk.Label(form, textvariable=self.config_path_var, style="Muted.TLabel", wraplength=600).grid(row=3, column=1, sticky="w", pady=8)
        buttons = ttk.Frame(self.setup_tab)
        buttons.pack(fill="x", pady=16)
        ttk.Button(buttons, text="Save configuration", style="Accent.TButton", command=self.save_configuration).pack(side="left")
        ttk.Button(buttons, text="Test SaaS health endpoint", command=self.test_connection).pack(side="left", padx=8)
        ttk.Checkbutton(self.setup_tab, text="Allow insecure HTTP for isolated LAN testing only (API key and telemetry will be unencrypted)", variable=self.allow_http_var).pack(anchor="w", pady=(0, 8))
        ttk.Label(self.setup_tab, text="The health check calls public GET /health without sending your API key. It verifies reachability and TLS, not API-key validity.", style="Muted.TLabel", wraplength=850).pack(anchor="w")

    def _build_sources(self) -> None:
        ttk.Label(self.sources_tab, text="Collection profile", style="Title.TLabel").pack(anchor="w")
        ttk.Label(self.sources_tab, text="Choose the local collection profile. This uses the existing profile definitions; it does not add or change collection adapters.", style="Muted.TLabel", wraplength=850).pack(anchor="w", pady=(4, 16))
        self.profile_var = tk.StringVar(value="server")
        profile_box = ttk.LabelFrame(self.sources_tab, text="Profile", padding=16)
        profile_box.pack(fill="x")
        ttk.Label(profile_box, text="Profile").pack(side="left", padx=(0, 12))
        ttk.Combobox(profile_box, textvariable=self.profile_var, values=PROFILES, state="readonly", width=24).pack(side="left")
        descriptions = {
            "server": "Host metrics and discovered system/application logs.",
            "web": "Server profile with common web-server log paths.",
            "docker": "Host metrics, discovered logs and Docker log summaries.",
            "kubernetes": "Host metrics and Kubernetes log summaries.",
            "network": "Host metrics with network integration options configured separately.",
            "all": "Enables the existing Docker and Kubernetes log options plus log discovery.",
        }
        self.profile_description = tk.StringVar(value=descriptions["server"])
        ttk.Label(self.sources_tab, textvariable=self.profile_description, wraplength=850).pack(anchor="w", pady=12)
        self.profile_var.trace_add("write", lambda *_: self.profile_description.set(descriptions.get(self.profile_var.get(), "")))
        ttk.Label(self.sources_tab, text="Privacy protections, redaction, recursive allow-list filtering, durable queueing and SaaS payload schema remain controlled by the existing collector engine.", style="Muted.TLabel", wraplength=850).pack(anchor="w", pady=(18, 0))
        ttk.Button(self.sources_tab, text="Save selected profile", command=self.save_profile).pack(anchor="w", pady=16)

    def _build_diagnostics(self) -> None:
        ttk.Label(self.diagnostics_tab, text="Diagnostics", style="Title.TLabel").pack(anchor="w")
        ttk.Label(self.diagnostics_tab, text="Local checks and a sanitized operational summary. Secrets are never included.", style="Muted.TLabel").pack(anchor="w", pady=(4, 14))
        self.diag_text = tk.Text(self.diagnostics_tab, height=22, wrap="word", relief="flat", padx=12, pady=12, font=("Consolas", 10), bg="#ffffff", fg="#172033")
        self.diag_text.pack(fill="both", expand=True)
        ttk.Button(self.diagnostics_tab, text="Run local checks", command=self.run_diagnostics).pack(anchor="e", pady=(12, 0))

    def _build_egress(self) -> None:
        ttk.Label(self.egress_tab, text="Outbound egress evidence", style="Title.TLabel").pack(anchor="w")
        ttk.Label(self.egress_tab, text="Shows locally recorded sanitized request bodies and verifies the tamper-evident audit chain. This is local evidence, not proof of SaaS persistence.", style="Muted.TLabel", wraplength=850).pack(anchor="w", pady=(4, 12))
        self.egress_text = tk.Text(self.egress_tab, height=24, wrap="none", relief="flat", padx=12, pady=12, font=("Consolas", 9), bg="#ffffff", fg="#172033")
        self.egress_text.pack(fill="both", expand=True)
        buttons = ttk.Frame(self.egress_tab)
        buttons.pack(fill="x", pady=(10, 0))
        ttk.Button(buttons, text="Refresh latest payloads", command=self.refresh_egress).pack(side="left")
        ttk.Button(buttons, text="Verify audit integrity", command=self.verify_egress).pack(side="left", padx=8)

    def refresh_egress(self) -> None:
        self.egress_text.delete("1.0", "end")
        try:
            settings = load_settings()
            queue = DurableQueue(settings.queue_path)
            rows = queue.audit_rows(50)
            if not rows:
                self.egress_text.insert("1.0", "No egress records yet. Run collection and send/dry-run workflows first.")
                return
            for row in rows:
                self.egress_text.insert("end", f"{row['recorded_at']} | {row['stage']} | payload_id={row['payload_id']} | result={row['result']}\\n")
                self.egress_text.insert("end", json.dumps(row["payload"], indent=2, ensure_ascii=False) + "\\n\\n")
        except Exception as exc:
            self.egress_text.insert("1.0", f"Could not read egress audit: {exc}")

    def verify_egress(self) -> None:
        try:
            settings = load_settings()
            valid, checked, error = DurableQueue(settings.queue_path).verify_audit_chain()
            if valid:
                messagebox.showinfo("Egress audit verification", f"Valid hash chain. {checked} records verified.")
            else:
                messagebox.showerror("Egress audit verification", f"Verification failed after {checked} records: {error}")
        except Exception as exc:
            messagebox.showerror("Egress audit verification", str(exc))

    def _settings_or_none(self):
        try:
            return load_settings()
        except Exception:
            return None

    def refresh_dashboard(self) -> None:
        try:
            settings = load_settings()
            settings.validate_live()
            queue = DurableQueue(settings.queue_path)
            self.status_var.set("Configured")
            self.pending_var.set(str(queue.pending_count()))
            self.rejected_var.set(str(queue.rejected_count()))
            self.identity_var.set(settings.effective_collector_id or "—")
            self.url_var.set(settings.saas_base_url or self.url_var.get())
            self.id_var.set(settings.effective_collector_id or self.id_var.get())
            self.allow_http_var.set(bool(settings.allow_insecure_http))
            self.config_path_var.set(str(config_path()))
        except Exception:
            self.status_var.set("Setup required")
            self.pending_var.set("—")
            self.rejected_var.set("—")
            self.identity_var.set("—")

    def save_configuration(self) -> None:
        url, collector_id, api_key = self.url_var.get().strip(), self.id_var.get().strip(), self.key_var.get().strip()
        if not (url and collector_id and api_key):
            messagebox.showerror("Missing information", "Enter the SaaS URL, collector ID and API key.")
            return
        try:
            from urllib.parse import urlsplit
            parsed = urlsplit(url)
            loopback_http = parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                raise ValueError("Enter a valid http:// or https:// base URL.")
            if parsed.scheme == "http" and not loopback_http and not self.allow_http_var.get():
                raise ValueError("Remote HTTP is disabled. Enable the isolated-LAN testing option only if this network is trusted.")
            values = {"SAAS_BASE_URL": url.rstrip("/"), "API_KEY": api_key, "COLLECTOR_ID": collector_id,
                      "QUEUE_PATH": str(__import__("privis_collector.onboarding", fromlist=["default_data_dir"]).default_data_dir() / "collector_queue.sqlite3"),
                      "LOCAL_LOG_ARCHIVE_PATH": str(__import__("privis_collector.onboarding", fromlist=["default_data_dir"]).default_data_dir() / "encrypted-logs"),
                      "ALLOW_INSECURE_HTTP": str(bool(parsed.scheme == "http" and not loopback_http and self.allow_http_var.get())).lower()}
            values.update(profile_values(self.profile_var.get()))
            path = config_path()
            if path.exists():
                if not messagebox.askyesno("Replace configuration?", f"A configuration already exists at {path}. Replace it?"):
                    return
            saved = write_config(values, path, overwrite=path.exists())
            self.key_var.set("")
            self.config_path_var.set(str(saved))
            self.allow_http_var.set(bool(parsed.scheme == "http" and not loopback_http and self.allow_http_var.get()))
            self.refresh_dashboard()
            messagebox.showinfo("Configuration saved", f"Saved protected configuration to:\n{saved}\n\nThe API key was not displayed.")
        except Exception as exc:
            messagebox.showerror("Could not save configuration", str(exc))

    def save_profile(self) -> None:
        path = config_path()
        if not path.exists():
            messagebox.showwarning("Setup required", "Save the SaaS connection first.")
            return
        try:
            # Preserve existing settings and credential values while changing only profile keys.
            settings = load_settings()
            # Re-serialize the complete existing settings model so changing a profile
            # cannot silently discard unrelated customer configuration.
            values = {name.upper(): str(value).lower() if isinstance(value, bool) else str(value) for name, value in settings.model_dump().items()}
            values.update(profile_values(self.profile_var.get()))
            write_config(values, path, overwrite=True)
            messagebox.showinfo("Profile saved", f"Saved '{self.profile_var.get()}' profile. Restart the collector for changes to take effect.")
        except Exception as exc:
            messagebox.showerror("Could not save profile", str(exc))

    def test_connection(self) -> None:
        url = self.url_var.get().strip().rstrip("/")
        if not url:
            messagebox.showerror("Missing URL", "Enter the SaaS base URL first.")
            return
        allow_remote_http = self.allow_http_var.get()
        def worker():
            try:
                from urllib.parse import urlsplit
                parsed = urlsplit(url)
                if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
                    raise ValueError("Enter only the SaaS origin, for example https://collector.example.com:8080")
                if parsed.scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"} and not allow_remote_http:
                    raise ValueError("Remote HTTP is disabled. Enable the isolated-LAN testing option only on a trusted network.")
                response = httpx.get(url + "/health", timeout=10, follow_redirects=False)
                if response.status_code in (401, 403):
                    result = f"Health endpoint unexpectedly requires authentication (HTTP {response.status_code}). API key was not sent."
                elif response.status_code >= 500:
                    result = f"SaaS health endpoint returned HTTP {response.status_code}."
                elif response.is_success:
                    result = f"SaaS health endpoint reachable (HTTP {response.status_code}). API-key validity is not tested."
                else:
                    result = f"Endpoint responded with HTTP {response.status_code}. API-key validity is not tested."
                self.after(0, lambda: messagebox.showinfo("Connection test", result))
            except Exception as exc:
                self.after(0, lambda: messagebox.showerror("Connection test failed", str(exc)))
        threading.Thread(target=worker, daemon=True).start()

    def start_collector(self) -> None:
        if self.collector_process and self.collector_process.poll() is None:
            return
        if not config_path().exists():
            messagebox.showwarning("Setup required", "Configure the SaaS connection before starting the collector.")
            return
        try:
            env = os.environ.copy()
            env["PRIVIS_CONFIG_FILE"] = str(config_path())
            env.pop("PRIVIS_ALLOW_INSECURE_HTTP", None)
            creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0
            settings = load_settings()
            settings.validate_live()
            log_dir = settings.queue_path.expanduser().parent
            log_dir.mkdir(parents=True, exist_ok=True)
            log_path = log_dir / "gui-managed-collector.log"
            self.process_log_handle = log_path.open("a", encoding="utf-8")
            try:
                os.chmod(log_path, 0o600)
            except OSError:
                pass
            if getattr(sys, "frozen", False):
                cli_name = "Privis-Collector.exe" if os.name == "nt" else "Privis-Collector"
                cli_path = Path(sys.executable).resolve().with_name(cli_name)
                if not cli_path.exists():
                    raise FileNotFoundError(f"CLI binary not found beside GUI binary: {cli_path}")
                command = [str(cli_path), "run"]
            else:
                source_root = Path(__file__).resolve().parent.parent
                command = [sys.executable, str(source_root / "privis_cli.py"), "run"]
            self.collector_process = subprocess.Popen(command,
                env=env, stdout=self.process_log_handle, stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL, creationflags=creationflags,
                start_new_session=(os.name != "nt"))
            self.process_var.set(f"Started · PID {self.collector_process.pid}")
            self.start_button.configure(state="disabled")
            self.stop_button.configure(state="normal")
        except Exception as exc:
            messagebox.showerror("Could not start collector", str(exc))

    def stop_collector(self) -> None:
        if self.collector_process and self.collector_process.poll() is None:
            self.collector_process.terminate()
            try:
                self.collector_process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.collector_process.kill()
            self.process_var.set("Stopped")
            if self.process_log_handle:
                self.process_log_handle.close()
                self.process_log_handle = None
            if self.process_log_handle:
                self.process_log_handle.close()
                self.process_log_handle = None
        self.start_button.configure(state="normal")
        self.stop_button.configure(state="disabled")
        self.refresh_dashboard()

    def run_diagnostics(self) -> None:
        lines = [f"{APP_TITLE} — {APP_VERSION}", f"Platform: {sys.platform}", f"Python: {sys.version.split()[0]}", f"Config path: {config_path()}", ""]
        try:
            settings = load_settings()
            lines.extend([f"Configuration file exists: {config_path().exists()}", f"SaaS URL configured: {bool(settings.saas_base_url)}", f"Collector ID configured: {bool(settings.effective_collector_id)}", f"API key configured: {bool(settings.api_key)}", f"TLS verification: {settings.tls_verify}", f"Queue path: {settings.queue_path}"])
            try:
                queue = DurableQueue(settings.queue_path)
                lines.extend([f"Pending events: {queue.pending_count()}", f"Rejected events: {queue.rejected_count()}", f"Egress audit records: {queue.audit_count()}"])
            except Exception as exc:
                lines.append(f"Queue check: FAILED ({exc})")
            try:
                settings.validate_live(); lines.append("Configuration validation: PASS")
            except Exception as exc:
                lines.append(f"Configuration validation: CHECK ({exc})")
        except Exception as exc:
            lines.append(f"Settings load: CHECK ({exc})")
        lines.extend(["", "Security note: API key value is intentionally excluded from this report.", "Health endpoint checks do not validate API-key authorization."])
        self.diag_text.delete("1.0", "end")
        self.diag_text.insert("1.0", "\n".join(lines))

    def _periodic_refresh(self) -> None:
        if self.collector_process and self.collector_process.poll() is not None:
            self.process_var.set(f"Collector process exited (code {self.collector_process.returncode})")
            self.collector_process = None
            if self.process_log_handle:
                self.process_log_handle.close()
                self.process_log_handle = None
            self.start_button.configure(state="normal")
            self.stop_button.configure(state="disabled")
        self.refresh_dashboard()
        self.after(5000, self._periodic_refresh)

    def _on_close(self) -> None:
        if self.collector_process and self.collector_process.poll() is None:
            if not messagebox.askyesno("Collector is running", "Stop the collector process started by this window and exit?"):
                return
            self.stop_collector()
        self.destroy()


def main() -> None:
    app = CollectorDesktopApp()
    app.mainloop()


if __name__ == "__main__":
    main()
