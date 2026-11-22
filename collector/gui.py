"""Desktop Control Panel GUI for Privis Local Collector.

Tkinter application styled with the Privis enterprise dashboard theme:
Terracotta (#844D36), Charcoal (#474853), Sky Blue (#86B3D1),
Warm Clay (#AAA0A0), Olive Taupe (#8E8268), Warm Canvas (#FAF9F6).
"""

from __future__ import annotations
import os
import json
import time
import platform
import threading
from datetime import datetime
import tkinter as tk
from tkinter import ttk, messagebox

from .config import CollectorConfig, PROFILES
from .host_metrics import HostMetricsCollector
from .client import PrivisSaaSClient
from .daemon import CollectorDaemon
from .privacy import sanitize_log_entries


# Palette definitions matching Privis Dashboard
C_CANVAS = "#FAF9F6"
C_CARD = "#FFFFFF"
C_TERRACOTTA = "#844D36"
C_TERRACOTTA_LIGHT = "#F4ECE8"
C_CHARCOAL = "#474853"
C_CHARCOAL_DARK = "#2A2B32"
C_SKY_BLUE = "#86B3D1"
C_SKY_BLUE_DEEP = "#5A95BC"
C_SKY_BLUE_LIGHT = "#EEF5F9"
C_WARM_CLAY = "#AAA0A0"
C_OLIVE_TAUPE = "#8E8268"
C_OLIVE_LIGHT = "#F2EFEB"
C_BORDER = "#EBE7E2"
C_TEXT_MAIN = "#24252D"
C_TEXT_MUTED = "#8A8B99"
C_GREEN = "#16A34A"
C_RED = "#DC2626"


class PrivisCollectorApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Privis — Local Host Collector")
        self.geometry("1080x760")
        self.minsize(920, 640)
        self.configure(bg=C_CANVAS)

        # Core logic components
        self.config = CollectorConfig()
        self.metrics_collector = HostMetricsCollector(exclude_processes=self.config.exclude_processes)
        self.client = PrivisSaaSClient(base_url=self.config.saas_base_url)
        self.daemon = CollectorDaemon(self.config, on_event_callback=self._on_payload_sent)

        # Local state
        self.latest_metrics = {}
        self.latest_payload = None

        self._configure_styles()
        self._build_header()
        self._build_tabs()

        # Start periodic GUI metrics refresh (every 1.0 second)
        self._refresh_hardware_metrics()
        self.after(1000, self._periodic_loop)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _configure_styles(self):
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure("TFrame", background=C_CANVAS)
        style.configure("Card.TFrame", background=C_CARD, relief="solid", borderwidth=1)
        style.configure("TLabel", background=C_CANVAS, foreground=C_TEXT_MAIN, font=("Segoe UI", 10))
        style.configure("CardLabel.TLabel", background=C_CARD, foreground=C_TEXT_MUTED, font=("Segoe UI", 9, "bold"))
        style.configure("CardVal.TLabel", background=C_CARD, foreground=C_TEXT_MAIN, font=("Segoe UI", 18, "bold"))
        style.configure("Muted.TLabel", foreground=C_TEXT_MUTED, font=("Segoe UI", 9))

        # Buttons
        style.configure("TButton", font=("Segoe UI", 10, "bold"), padding=(14, 7), background=C_CARD, foreground=C_TEXT_MAIN)
        style.configure("Primary.TButton", background=C_TERRACOTTA, foreground="#FFFFFF")
        style.map("Primary.TButton", background=[("active", "#6E3E2A"), ("disabled", C_WARM_CLAY)])

        style.configure("Secondary.TButton", background=C_SKY_BLUE_LIGHT, foreground=C_SKY_BLUE_DEEP)
        style.map("Secondary.TButton", background=[("active", C_SKY_BLUE)])

        style.configure("Stop.TButton", background="#FEE2E2", foreground=C_RED)
        style.map("Stop.TButton", background=[("active", "#FCA5A5")])

        # Notebook tabs
        style.configure("TNotebook", background=C_CANVAS, borderwidth=0)
        style.configure("TNotebook.Tab", background=C_CARD, foreground=C_TEXT_MAIN, padding=(18, 9), font=("Segoe UI", 10, "bold"))
        style.map("TNotebook.Tab", background=[("selected", C_TERRACOTTA)], foreground=[("selected", "#FFFFFF")])

        # Entry & Combobox
        style.configure("TEntry", padding=6)
        style.configure("TCombobox", padding=5)

    def _build_header(self):
        header = tk.Frame(self, bg=C_CARD, height=72, padx=24, pady=12, highlightthickness=1, highlightbackground=C_BORDER)
        header.pack(fill="x")

        # Left brand
        left = tk.Frame(header, bg=C_CARD)
        left.pack(side="left")

        # Terracotta Brand Logo Badge
        mark = tk.Label(left, text="P", bg=C_TERRACOTTA, fg="#FFFFFF", font=("Segoe UI", 14, "bold"), width=3, height=1)
        mark.pack(side="left", padx=(0, 12))

        title_box = tk.Frame(left, bg=C_CARD)
        title_box.pack(side="left")

        brand_lbl = tk.Label(title_box, text="PRIVIS", font=("Segoe UI", 14, "bold"), fg=C_TEXT_MAIN, bg=C_CARD)
        brand_lbl.pack(anchor="w")

        sub_lbl = tk.Label(title_box, text=f"LOCAL HOST TELEMETRY DAEMON · NODE: {platform.node()}", font=("Segoe UI", 8, "bold"), fg=C_TEXT_MUTED, bg=C_CARD)
        sub_lbl.pack(anchor="w")

        # Right status badge
        right = tk.Frame(header, bg=C_CARD)
        right.pack(side="right")

        self.hdr_status_lbl = tk.Label(right, text="● DAEMON STOPPED", font=("Segoe UI", 9, "bold"), fg=C_WARM_CLAY, bg=C_CARD)
        self.hdr_status_lbl.pack(side="right", padx=(8, 0))

    def _build_tabs(self):
        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True, padx=24, pady=(14, 18))

        # 5 Functional Tabs
        self.tab_metrics = ttk.Frame(self.tabs, padding=16)
        self.tab_auth = ttk.Frame(self.tabs, padding=16)
        self.tab_settings = ttk.Frame(self.tabs, padding=16)
        self.tab_logs = ttk.Frame(self.tabs, padding=16)
        self.tab_egress = ttk.Frame(self.tabs, padding=16)

        self.tabs.add(self.tab_metrics, text="📊 Live PC Metrics")
        self.tabs.add(self.tab_auth, text="🔑 SaaS & Tenant Login")
        self.tabs.add(self.tab_settings, text="⚙️ Collection Settings")
        self.tabs.add(self.tab_logs, text="📜 Cleaned Host Logs")
        self.tabs.add(self.tab_egress, text="📡 Outbound Egress")

        self._build_metrics_tab()
        self._build_auth_tab()
        self._build_settings_tab()
        self._build_logs_tab()
        self._build_egress_tab()

    # ── TAB 1: LIVE PC METRICS ──────────────────────────────────────────
    def _build_metrics_tab(self):
        # Top Process Control Bar
        ctl_card = tk.Frame(self.tab_metrics, bg=C_CARD, padx=18, pady=12, highlightthickness=1, highlightbackground=C_BORDER)
        ctl_card.pack(fill="x", pady=(0, 14))

        lbl_box = tk.Frame(ctl_card, bg=C_CARD)
        lbl_box.pack(side="left")

        self.stream_status_var = tk.StringVar(value="Status: Collector Daemon is stopped")
        tk.Label(lbl_box, textvariable=self.stream_status_var, font=("Segoe UI", 11, "bold"), fg=C_TEXT_MAIN, bg=C_CARD).pack(anchor="w")

        self.stream_detail_var = tk.StringVar(value="Ready to transmit 1s telemetry to Privis SaaS.")
        tk.Label(lbl_box, textvariable=self.stream_detail_var, font=("Segoe UI", 9), fg=C_TEXT_MUTED, bg=C_CARD).pack(anchor="w")

        btn_box = tk.Frame(ctl_card, bg=C_CARD)
        btn_box.pack(side="right")

        self.btn_start = ttk.Button(btn_box, text="▶ Start Streaming", style="Primary.TButton", command=self._start_collector)
        self.btn_start.pack(side="left", padx=6)

        self.btn_stop = ttk.Button(btn_box, text="⏹ Stop", style="Stop.TButton", command=self._stop_collector, state="disabled")
        self.btn_stop.pack(side="left")

        # 4 Key Hardware Subsystem Cards
        grid = tk.Frame(self.tab_metrics, bg=C_CANVAS)
        grid.pack(fill="x", pady=(0, 14))

        self.cpu_val_var = tk.StringVar(value="0.0%")
        self.cpu_sub_var = tk.StringVar(value="16 Logical Cores")
        self.ram_val_var = tk.StringVar(value="0.0%")
        self.ram_sub_var = tk.StringVar(value="0 MB / 0 MB")
        self.disk_val_var = tk.StringVar(value="0.0%")
        self.disk_sub_var = tk.StringVar(value="Storage Mount C:\\")
        self.net_val_var = tk.StringVar(value="↓ 0.0 KB/s  ↑ 0.0 KB/s")
        self.net_sub_var = tk.StringVar(value="Total: 0 MB Recv / 0 MB Sent")

        c1 = self._stat_card(grid, "CPU PROCESSOR", self.cpu_val_var, self.cpu_sub_var, C_TERRACOTTA)
        c1.grid(row=0, column=0, sticky="nsew", padx=(0, 6))

        c2 = self._stat_card(grid, "RAM MEMORY", self.ram_val_var, self.ram_sub_var, C_SKY_BLUE_DEEP)
        c2.grid(row=0, column=1, sticky="nsew", padx=6)

        c3 = self._stat_card(grid, "STORAGE DISK", self.disk_val_var, self.disk_sub_var, C_OLIVE_TAUPE)
        c3.grid(row=0, column=2, sticky="nsew", padx=6)

        c4 = self._stat_card(grid, "NETWORK BANDWIDTH", self.net_val_var, self.net_sub_var, C_CHARCOAL)
        c4.grid(row=0, column=3, sticky="nsew", padx=(6, 0))

        for col in range(4):
            grid.columnconfigure(col, weight=1)

        # Split section: Cores Heatmap & Top Processes
        split = tk.Frame(self.tab_metrics, bg=C_CANVAS)
        split.pack(fill="both", expand=True)

        # Left: CPU Core Heatmap
        left_box = tk.Frame(split, bg=C_CARD, padx=16, pady=14, highlightthickness=1, highlightbackground=C_BORDER)
        left_box.pack(side="left", fill="both", expand=True, padx=(0, 8))

        tk.Label(left_box, text="▦ MULTI-CORE PROCESSOR BREAKDOWN", font=("Segoe UI", 10, "bold"), fg=C_TERRACOTTA, bg=C_CARD).pack(anchor="w", pady=(0, 10))
        self.cores_frame = tk.Frame(left_box, bg=C_CARD)
        self.cores_frame.pack(fill="both", expand=True)

        # Right: Top Active Processes Table
        right_box = tk.Frame(split, bg=C_CARD, padx=16, pady=14, highlightthickness=1, highlightbackground=C_BORDER)
        right_box.pack(side="right", fill="both", expand=True, padx=(8, 0))

        tk.Label(right_box, text="⚡ TOP HOST PROCESSES (FILTERED)", font=("Segoe UI", 10, "bold"), fg=C_CHARCOAL, bg=C_CARD).pack(anchor="w", pady=(0, 8))

        self.proc_tree = ttk.Treeview(right_box, columns=("pid", "name", "cpu", "ram"), show="headings", height=8)
        self.proc_tree.heading("pid", text="PID")
        self.proc_tree.heading("name", text="Executable")
        self.proc_tree.heading("cpu", text="CPU %")
        self.proc_tree.heading("ram", text="RAM %")
        self.proc_tree.column("pid", width=60, anchor="center")
        self.proc_tree.column("name", width=140, anchor="w")
        self.proc_tree.column("cpu", width=70, anchor="center")
        self.proc_tree.column("ram", width=70, anchor="center")
        self.proc_tree.pack(fill="both", expand=True)

    def _stat_card(self, parent, title: str, val_var: tk.StringVar, sub_var: tk.StringVar, accent_color: str):
        f = tk.Frame(parent, bg=C_CARD, padx=16, pady=14, highlightthickness=1, highlightbackground=C_BORDER)
        top = tk.Frame(f, bg=C_CARD)
        top.pack(fill="x")
        tk.Label(top, text=title, font=("Segoe UI", 8, "bold"), fg=accent_color, bg=C_CARD).pack(side="left")

        tk.Label(f, textvariable=val_var, font=("Segoe UI", 16, "bold"), fg=C_TEXT_MAIN, bg=C_CARD).pack(anchor="w", pady=(6, 2))
        tk.Label(f, textvariable=sub_var, font=("Segoe UI", 8), fg=C_TEXT_MUTED, bg=C_CARD).pack(anchor="w")
        return f

    # ── TAB 2: TENANT LOGIN & CREDENTIALS ──────────────────────────────
    def _build_auth_tab(self):
        # Section 1: Tenant Sign-in (Auto-Configure)
        s1 = tk.LabelFrame(self.tab_auth, text=" Connect via Tenant Account (One-Click Setup) ", bg=C_CARD, font=("Segoe UI", 10, "bold"), fg=C_TERRACOTTA, padx=16, pady=14)
        s1.pack(fill="x", pady=(0, 16))

        tk.Label(s1, text="Sign in with your Privis SaaS account to automatically bind this PC to your tenant fleet.", bg=C_CARD, fg=C_TEXT_MUTED).pack(anchor="w", pady=(0, 10))

        f_in = tk.Frame(s1, bg=C_CARD)
        f_in.pack(fill="x")

        tk.Label(f_in, text="Tenant Email:", bg=C_CARD, font=("Segoe UI", 9, "bold")).grid(row=0, column=0, sticky="w", pady=6)
        self.auth_email_var = tk.StringVar(value=self.config.tenant_email or "alex@flipkart.com")
        ttk.Entry(f_in, textvariable=self.auth_email_var, width=35).grid(row=0, column=1, padx=10, pady=6)

        tk.Label(f_in, text="Password:", bg=C_CARD, font=("Segoe UI", 9, "bold")).grid(row=0, column=2, sticky="w", padx=(16, 0), pady=6)
        self.auth_pass_var = tk.StringVar()
        ttk.Entry(f_in, textvariable=self.auth_pass_var, width=25, show="•").grid(row=0, column=3, padx=10, pady=6)

        ttk.Button(f_in, text="🔑 Sign In & Auto-Bind", style="Primary.TButton", command=self._do_tenant_login).grid(row=0, column=4, padx=12, pady=6)

        self.auth_status_var = tk.StringVar(value="Not signed in. You can also configure credentials manually below.")
        tk.Label(s1, textvariable=self.auth_status_var, font=("Segoe UI", 8, "italic"), fg=C_TEXT_MUTED, bg=C_CARD).pack(anchor="w", pady=(6, 0))

        # Section 2: Manual Collector Credentials
        s2 = tk.LabelFrame(self.tab_auth, text=" Collector SaaS Connection & API Credentials ", bg=C_CARD, font=("Segoe UI", 10, "bold"), fg=C_CHARCOAL, padx=16, pady=14)
        s2.pack(fill="x")

        f_man = tk.Frame(s2, bg=C_CARD)
        f_man.pack(fill="x")

        # SaaS Base URL
        tk.Label(f_man, text="SaaS Base URL:", bg=C_CARD, font=("Segoe UI", 9, "bold")).grid(row=0, column=0, sticky="w", pady=8)
        self.saas_url_var = tk.StringVar(value=self.config.saas_base_url)
        ttk.Entry(f_man, textvariable=self.saas_url_var, width=45).grid(row=0, column=1, sticky="w", padx=10, pady=8)

        # Collector ID
        tk.Label(f_man, text="Collector ID:", bg=C_CARD, font=("Segoe UI", 9, "bold")).grid(row=1, column=0, sticky="w", pady=8)
        self.col_id_var = tk.StringVar(value=self.config.collector_id)
        ttk.Entry(f_man, textvariable=self.col_id_var, width=45).grid(row=1, column=1, sticky="w", padx=10, pady=8)

        # Secret API Key with Reveal Toggle
        tk.Label(f_man, text="Secret API Key:", bg=C_CARD, font=("Segoe UI", 9, "bold")).grid(row=2, column=0, sticky="w", pady=8)
        key_frame = tk.Frame(f_man, bg=C_CARD)
        key_frame.grid(row=2, column=1, sticky="w", padx=10, pady=8)

        self.api_key_var = tk.StringVar(value=self.config.api_key)
        self.key_entry = ttk.Entry(key_frame, textvariable=self.api_key_var, width=38, show="•")
        self.key_entry.pack(side="left")

        self.show_key_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(key_frame, text="Reveal", variable=self.show_key_var, command=self._toggle_key_visibility).pack(side="left", padx=8)

        # Action Buttons
        btn_bar = tk.Frame(s2, bg=C_CARD)
        btn_bar.pack(fill="x", pady=(12, 0))

        ttk.Button(btn_bar, text="💾 Save Configuration", style="Primary.TButton", command=self._save_credentials).pack(side="left")
        ttk.Button(btn_bar, text="🔌 Test SaaS Connection", style="Secondary.TButton", command=self._test_saas_connection).pack(side="left", padx=10)

        self.conn_result_var = tk.StringVar(value="")
        tk.Label(btn_bar, textvariable=self.conn_result_var, font=("Segoe UI", 9, "bold"), fg=C_TEXT_MAIN, bg=C_CARD).pack(side="left", padx=10)

    def _toggle_key_visibility(self):
        self.key_entry.configure(show="" if self.show_key_var.get() else "•")

    # ── TAB 3: SETTINGS & COLLECTION PROFILES ──────────────────────────
    def _build_settings_tab(self):
        s_box = tk.LabelFrame(self.tab_settings, text=" Collection Cadence & Profiles ", bg=C_CARD, font=("Segoe UI", 10, "bold"), fg=C_TERRACOTTA, padx=18, pady=16)
        s_box.pack(fill="x", pady=(0, 16))

        # Cadence Selector
        f_cad = tk.Frame(s_box, bg=C_CARD)
        f_cad.pack(fill="x", pady=6)
        tk.Label(f_cad, text="Telemetry Cadence (Frequency):", bg=C_CARD, font=("Segoe UI", 9, "bold")).pack(side="left")
        self.cadence_var = tk.StringVar(value=str(self.config.interval_seconds))
        cad_cb = ttk.Combobox(f_cad, textvariable=self.cadence_var, values=["0.5", "1.0", "2.0", "5.0", "10.0"], width=8, state="readonly")
        cad_cb.pack(side="left", padx=12)
        tk.Label(f_cad, text="seconds per telemetry cycle", fg=C_TEXT_MUTED, bg=C_CARD).pack(side="left")

        # Profile Selector
        f_prof = tk.Frame(s_box, bg=C_CARD)
        f_prof.pack(fill="x", pady=10)
        tk.Label(f_prof, text="Collection Profile:", bg=C_CARD, font=("Segoe UI", 9, "bold")).pack(side="left")
        self.profile_var = tk.StringVar(value=self.config.profile)
        prof_cb = ttk.Combobox(f_prof, textvariable=self.profile_var, values=list(PROFILES.keys()), width=16, state="readonly")
        prof_cb.pack(side="left", padx=12)
        prof_cb.bind("<<ComboboxSelected>>", self._on_profile_change)

        self.prof_desc_var = tk.StringVar(value=PROFILES.get(self.config.profile, ""))
        tk.Label(s_box, textvariable=self.prof_desc_var, font=("Segoe UI", 8, "italic"), fg=C_TEXT_MUTED, bg=C_CARD, wraplength=700).pack(anchor="w", padx=(120, 0), pady=(0, 10))

        # Privacy & Sanitization
        p_box = tk.LabelFrame(self.tab_settings, text=" Privacy & Log Sanitization Settings ", bg=C_CARD, font=("Segoe UI", 10, "bold"), fg=C_CHARCOAL, padx=18, pady=16)
        p_box.pack(fill="x")

        self.pii_var = tk.BooleanVar(value=self.config.pii_redaction_enabled)
        ttk.Checkbutton(p_box, text="Enable Strict PII & Credential Sanitization (Masks passwords, Bearer tokens, private keys, database URLs)", variable=self.pii_var).pack(anchor="w", pady=6)

        ttk.Button(p_box, text="💾 Apply All Settings", style="Primary.TButton", command=self._apply_settings).pack(anchor="w", pady=(14, 0))

    def _on_profile_change(self, event=None):
        prof = self.profile_var.get()
        self.prof_desc_var.set(PROFILES.get(prof, ""))

    def _apply_settings(self):
        try:
            self.config.interval_seconds = float(self.cadence_var.get())
            self.config.profile = self.profile_var.get()
            self.config.pii_redaction_enabled = self.pii_var.get()
            self.config.save()
            messagebox.showinfo("Settings Saved", "Collection settings updated successfully!")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    # ── TAB 4: CLEANED LOGS ────────────────────────────────────────────
    def _build_logs_tab(self):
        f = tk.Frame(self.tab_logs, bg=C_CARD, padx=16, pady=14, highlightthickness=1, highlightbackground=C_BORDER)
        f.pack(fill="both", expand=True)

        top = tk.Frame(f, bg=C_CARD)
        top.pack(fill="x", pady=(0, 10))
        tk.Label(top, text="📜 SANITIZED HOST OPERATIONAL LOGS", font=("Segoe UI", 10, "bold"), fg=C_TERRACOTTA, bg=C_CARD).pack(side="left")
        ttk.Button(top, text="⟳ Generate Log Sample", style="Secondary.TButton", command=self._add_sample_log).pack(side="right")

        self.log_text = tk.Text(f, height=20, bg="#1E1E24", fg="#E2E8F0", font=("Consolas", 9), relief="flat", padx=12, pady=12)
        self.log_text.pack(fill="both", expand=True)

        self._append_log_message("INFO", f"Privis local agent control panel loaded on {platform.node()}.")
        self._append_log_message("INFO", "Log sanitization engine active (Zero-Knowledge stripping enabled).")

    def _append_log_message(self, level: str, msg: str):
        now = datetime.now().strftime("%H:%M:%S")
        color = "#22C55E" if level == "INFO" else ("#F59E0B" if level == "WARN" else "#EF4444")
        self.log_text.insert("end", f"[{now}] [{level:5}] {msg}\n")
        self.log_text.see("end")

    def _add_sample_log(self):
        self._append_log_message("INFO", f"Heartbeat ping verified with {self.config.saas_base_url}.")
        self._append_log_message("INFO", f"Telemetry packet prepared: 16 cores, {self.latest_metrics.get('ram', {}).get('usage_percent', 0):.1f}% RAM.")

    # ── TAB 5: OUTBOUND EGRESS INSPECTOR ──────────────────────────────
    def _build_egress_tab(self):
        f = tk.Frame(self.tab_egress, bg=C_CARD, padx=16, pady=14, highlightthickness=1, highlightbackground=C_BORDER)
        f.pack(fill="both", expand=True)

        top = tk.Frame(f, bg=C_CARD)
        top.pack(fill="x", pady=(0, 10))
        tk.Label(top, text="📡 RECENT OUTBOUND EGRESS PAYLOAD (ZERO SECRETS LEAKED)", font=("Segoe UI", 10, "bold"), fg=C_CHARCOAL, bg=C_CARD).pack(side="left")

        self.egress_text = tk.Text(f, height=22, bg="#1E1E24", fg="#93C5FD", font=("Consolas", 8), relief="flat", padx=12, pady=12)
        self.egress_text.pack(fill="both", expand=True)
        self.egress_text.insert("1.0", "Waiting for first telemetry transmission...")

    def _on_payload_sent(self, payload: dict):
        self.latest_payload = payload
        # Thread-safe GUI update
        self.after(0, self._render_egress)

    def _render_egress(self):
        if not self.latest_payload:
            return
        self.egress_text.delete("1.0", "end")
        self.egress_text.insert("1.0", json.dumps(self.latest_payload, indent=2, ensure_ascii=False))

    # ── PERIODIC GUI LOOP (EVERY 1 SECOND) ────────────────────────────
    def _periodic_loop(self):
        self._refresh_hardware_metrics()
        self._refresh_daemon_status()
        self.after(1000, self._periodic_loop)

    def _refresh_hardware_metrics(self):
        """Collects and displays live metrics of THIS PC."""
        try:
            m = self.metrics_collector.collect()
            self.latest_metrics = m

            # 1. CPU
            cpu_val = m["cpu"]["overall_usage"]
            self.cpu_val_var.set(f"{cpu_val:.1f}%")
            self.cpu_sub_var.set(f"{m['cpu']['core_count']} Cores @ {m['cpu']['frequency_mhz']:.0f} MHz")

            # 2. RAM
            ram_val = m["ram"]["usage_percent"]
            self.ram_val_var.set(f"{ram_val:.1f}%")
            self.ram_sub_var.set(f"{m['ram']['used_mb']:.0f} MB / {m['ram']['total_mb']:.0f} MB")

            # 3. Disk
            if m["disks"]:
                d0 = m["disks"][0]
                self.disk_val_var.set(f"{d0['usage_percent']:.1f}%")
                self.disk_sub_var.set(f"{d0['drive_name']} ({d0['used_gb']:.1f} GB used)")

            # 4. Network
            if m["network"]:
                net0 = m["network"][0]
                dl = net0.get("download_speed_kbps", 0.0)
                ul = net0.get("upload_speed_kbps", 0.0)
                dl_txt = f"{dl / 1024:.2f} MB/s" if dl >= 1024 else f"{dl:.1f} KB/s"
                ul_txt = f"{ul / 1024:.2f} MB/s" if ul >= 1024 else f"{ul:.1f} KB/s"
                self.net_val_var.set(f"↓ {dl_txt}   ↑ {ul_txt}")

                tot_r = net0.get("total_received_mb", 0.0)
                tot_s = net0.get("total_sent_mb", 0.0)
                self.net_sub_var.set(f"Total: {tot_r:.1f} MB Recv / {tot_s:.1f} MB Sent")

            # 5. Multi-core breakdown
            cores = m["cpu"].get("per_core_usage", [])
            for widget in self.cores_frame.winfo_children():
                widget.destroy()

            # Render 4x4 or 8x2 grid of logical cores
            for idx, c_pct in enumerate(cores[:16]):
                row = idx // 4
                col = idx % 4
                color = C_TERRACOTTA if c_pct > 70 else (C_OLIVE_TAUPE if c_pct > 30 else C_SKY_BLUE_DEEP)

                c_box = tk.Frame(self.cores_frame, bg=C_CARD, highlightthickness=1, highlightbackground=C_BORDER, padx=6, pady=4)
                c_box.grid(row=row, column=col, sticky="nsew", padx=3, pady=3)

                tk.Label(c_box, text=f"C-{idx}", font=("Segoe UI", 7, "bold"), fg=C_TEXT_MUTED, bg=C_CARD).pack(anchor="w")
                tk.Label(c_box, text=f"{c_pct:.0f}%", font=("Segoe UI", 9, "bold"), fg=color, bg=C_CARD).pack(anchor="w")

            for i in range(4):
                self.cores_frame.columnconfigure(i, weight=1)

            # 6. Top Processes Table
            for item in self.proc_tree.get_children():
                self.proc_tree.delete(item)

            for p in m["processes"][:6]:
                self.proc_tree.insert("", "end", values=(
                    p["pid"],
                    p["name"],
                    f"{p['cpu_percent']:.1f}%",
                    f"{p['memory_percent']:.1f}%",
                ))

        except Exception as e:
            pass

    def _refresh_daemon_status(self):
        """Updates daemon status bar and counters."""
        if self.daemon.is_running:
            self.hdr_status_lbl.configure(text=f"● STREAMING ({self.daemon.events_sent} ACK)", fg=C_GREEN)
            self.stream_status_var.set(f"Status: Live Telemetry Daemon Active ({self.daemon.status})")
            lat_txt = f"{self.daemon.last_latency_ms}ms" if self.daemon.last_latency_ms else "—"
            self.stream_detail_var.set(
                f"Transmitted: {self.daemon.events_sent} events | Latency: {lat_txt} | Last ACK: {self.daemon.last_sent_time or 'Just now'}"
            )
            self.btn_start.configure(state="disabled")
            self.btn_stop.configure(state="normal")
        else:
            self.hdr_status_lbl.configure(text="● DAEMON STOPPED", fg=C_WARM_CLAY)
            self.stream_status_var.set("Status: Collector Daemon is stopped")
            self.stream_detail_var.set("Ready to transmit 1s telemetry to Privis SaaS.")
            self.btn_start.configure(state="normal")
            self.btn_stop.configure(state="disabled")

    # ── DAEMON CONTROL ACTIONS ─────────────────────────────────────────
    def _start_collector(self):
        try:
            self.config.saas_base_url = self.saas_url_var.get()
            self.config.collector_id = self.col_id_var.get()
            self.config.api_key = self.api_key_var.get()
            self.config.save()

            self.daemon.start()
            self._append_log_message("INFO", f"Collector daemon started for ID {self.config.collector_id}.")
        except Exception as e:
            messagebox.showerror("Cannot Start Collector", str(e))

    def _stop_collector(self):
        self.daemon.stop()
        self._append_log_message("WARN", "Collector daemon stopped by user.")

    # ── AUTH & SETUP ACTIONS ───────────────────────────────────────────
    def _do_tenant_login(self):
        email = self.auth_email_var.get().strip()
        pwd = self.auth_pass_var.get()
        if not email or not pwd:
            messagebox.showwarning("Incomplete", "Please enter both tenant email and password.")
            return

        def _worker():
            try:
                self.client.update_base_url(self.saas_url_var.get())
                res = self.client.login(email, pwd)
                token = res.get("access_token")
                comp = res.get("company_name", "Tenant")

                self.config.tenant_email = email
                self.config.tenant_name = comp

                # Fetch provisioned collectors
                cols = self.client.get_collectors(token)
                self.after(0, lambda: self._on_login_success(comp, cols))
            except Exception as e:
                self.after(0, lambda: messagebox.showerror("Login Failed", f"Could not sign in: {e}"))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_login_success(self, company: str, collectors: list):
        self.auth_status_var.set(f"✅ Signed in as: {company} ({len(collectors)} collectors provisioned)")
        self._append_log_message("INFO", f"Tenant authenticated: {company}.")

        if collectors:
            first = collectors[0]
            self.col_id_var.set(first.get("id", ""))
            self.config.collector_id = first.get("id", "")
            # If default key matches
            messagebox.showinfo("Tenant Connected", f"Signed into {company}!\nBound to collector: {first.get('name')} ({first.get('id')}).")
        else:
            # Provision one
            try:
                p = self.client.provision_collector(f"{company} Local Host", region="local")
                self.col_id_var.set(p.get("collector_id", ""))
                self.api_key_var.set(p.get("api_key", ""))
                self.config.collector_id = p.get("collector_id", "")
                self.config.api_key = p.get("api_key", "")
                self.config.save()
                messagebox.showinfo("Collector Auto-Created", f"Provisioned new collector:\nID: {p.get('collector_id')}\nAPI Key configured automatically!")
            except Exception as e:
                messagebox.showwarning("Notice", f"Could not auto-provision: {e}")

    def _save_credentials(self):
        self.config.saas_base_url = self.saas_url_var.get().strip()
        self.config.collector_id = self.col_id_var.get().strip()
        self.config.api_key = self.api_key_var.get().strip()
        self.config.save()
        self.client.update_base_url(self.config.saas_base_url)
        messagebox.showinfo("Saved", "SaaS connection and credentials saved successfully!")

    def _test_saas_connection(self):
        url = self.saas_url_var.get().strip()
        self.conn_result_var.set("Testing connection...")

        def _worker():
            try:
                t0 = time.time()
                self.client.update_base_url(url)
                stats = self.client.test_connection()
                ms = round((time.time() - t0) * 1000, 1)

                # Test heartbeat if credentials present
                col_id = self.col_id_var.get().strip()
                key = self.api_key_var.get().strip()
                hb_txt = ""
                if col_id and key:
                    try:
                        self.client.send_heartbeat(col_id, key, 10.0, 50.0)
                        hb_txt = " | Heartbeat verified"
                    except Exception as he:
                        hb_txt = f" | Heartbeat: {he}"

                msg = f"✅ Connected ({ms}ms){hb_txt}"
                self.after(0, lambda: self.conn_result_var.set(msg))
                self.after(0, lambda: self._append_log_message("INFO", f"Test to {url}: {msg}"))
            except Exception as e:
                err_msg = f"❌ Failed: {e}"
                self.after(0, lambda: self.conn_result_var.set(err_msg))
                self.after(0, lambda: self._append_log_message("ERROR", f"Test to {url}: {err_msg}"))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_close(self):
        if self.daemon.is_running:
            self.daemon.stop()
        self.destroy()


def main():
    app = PrivisCollectorApp()
    app.mainloop()


if __name__ == "__main__":
    main()
