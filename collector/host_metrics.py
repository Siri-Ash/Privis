"""Host hardware metrics collector for local machine."""

from __future__ import annotations
import time
import platform
from typing import Dict, Any, List
import psutil

# Windows system/idle processes to exclude from top-process list
DEFAULT_EXCLUDE_PROCESSES = {
    "System Idle Process", "System", "Registry", "Idle",
    "Memory Compression", "Secure System",
}


class HostMetricsCollector:
    def __init__(self, exclude_processes=None):
        self.exclude_processes = set(exclude_processes or DEFAULT_EXCLUDE_PROCESSES)
        self._prev_snapshot_time: float = time.time()
        try:
            self._prev_global_net = psutil.net_io_counters()
        except Exception:
            self._prev_global_net = None
        try:
            self._prev_net_io = psutil.net_io_counters(pernic=True)
        except Exception:
            self._prev_net_io = {}
        try:
            self._prev_disk_io = psutil.disk_io_counters(perdisk=True) or {}
        except Exception:
            self._prev_disk_io = {}

    def calc_net_metrics(self) -> List[Dict[str, Any]]:
        """Computes real-time download and upload KB/s and totals."""
        now = time.time()
        elapsed = max(now - self._prev_snapshot_time, 0.1)

        # 1. System-wide network IO delta
        global_dl_kbps = 0.0
        global_ul_kbps = 0.0
        global_recv_mb = 0.0
        global_sent_mb = 0.0

        try:
            cur_global = psutil.net_io_counters()
            if self._prev_global_net:
                rx_delta = max(cur_global.bytes_recv - self._prev_global_net.bytes_recv, 0)
                tx_delta = max(cur_global.bytes_sent - self._prev_global_net.bytes_sent, 0)
                global_dl_kbps = round((rx_delta / 1024) / elapsed, 2)
                global_ul_kbps = round((tx_delta / 1024) / elapsed, 2)
            global_recv_mb = round(cur_global.bytes_recv / (1024 * 1024), 2)
            global_sent_mb = round(cur_global.bytes_sent / (1024 * 1024), 2)
            self._prev_global_net = cur_global
        except Exception:
            pass

        # 2. Per-interface metrics
        net_addrs = {}
        try:
            net_addrs = psutil.net_if_addrs()
        except Exception:
            pass

        primary_ip = "127.0.0.1"
        for nic_name, addrs in net_addrs.items():
            for a in addrs:
                if a.family == 2 and not a.address.startswith("127.") and not a.address.startswith("169.254."):
                    primary_ip = a.address
                    break
            if primary_ip != "127.0.0.1":
                break

        summary_nic = {
            "interface": "Primary Network",
            "ip_address": primary_ip,
            "download_speed_kbps": global_dl_kbps,
            "upload_speed_kbps": global_ul_kbps,
            "total_received_mb": global_recv_mb,
            "total_sent_mb": global_sent_mb,
        }

        nic_list = []
        try:
            cur_pernic = psutil.net_io_counters(pernic=True)
            for nic, cur_io in cur_pernic.items():
                prev_io = self._prev_net_io.get(nic)
                dl_spd = 0.0
                ul_spd = 0.0
                if prev_io:
                    r_d = max(cur_io.bytes_recv - prev_io.bytes_recv, 0)
                    t_d = max(cur_io.bytes_sent - prev_io.bytes_sent, 0)
                    dl_spd = round((r_d / 1024) / elapsed, 2)
                    ul_spd = round((t_d / 1024) / elapsed, 2)

                recv_mb = round(cur_io.bytes_recv / (1024 * 1024), 2)
                sent_mb = round(cur_io.bytes_sent / (1024 * 1024), 2)

                addrs = net_addrs.get(nic, [])
                ip = next((a.address for a in addrs if a.family == 2), "0.0.0.0")

                if recv_mb > 0 or sent_mb > 0 or dl_spd > 0 or ul_spd > 0:
                    nic_list.append({
                        "interface": nic,
                        "ip_address": ip,
                        "download_speed_kbps": dl_spd,
                        "upload_speed_kbps": ul_spd,
                        "total_received_mb": recv_mb,
                        "total_sent_mb": sent_mb,
                    })
            self._prev_net_io = cur_pernic
        except Exception:
            pass

        nic_list.sort(key=lambda x: x["total_received_mb"] + x["total_sent_mb"], reverse=True)
        return [summary_nic] + nic_list

    def calc_disk_speeds(self) -> Dict[str, Dict[str, float]]:
        """Calculates per-disk read/write speeds in MB/s."""
        now = time.time()
        elapsed = max(now - self._prev_snapshot_time, 0.1)
        speeds = {}
        try:
            cur = psutil.disk_io_counters(perdisk=True) or {}
            for disk, cur_io in cur.items():
                prev_io = self._prev_disk_io.get(disk)
                if prev_io:
                    r_delta = max(cur_io.read_bytes - prev_io.read_bytes, 0)
                    w_delta = max(cur_io.write_bytes - prev_io.write_bytes, 0)
                    speeds[disk] = {
                        "read_mbps": round((r_delta / (1024 * 1024)) / elapsed, 2),
                        "write_mbps": round((w_delta / (1024 * 1024)) / elapsed, 2),
                    }
                else:
                    speeds[disk] = {"read_mbps": 0.0, "write_mbps": 0.0}
            self._prev_disk_io = cur
        except Exception:
            pass
        return speeds

    def collect(self) -> Dict[str, Any]:
        """Collects complete snapshot of local machine hardware metrics."""
        # ── CPU ──────────────────────────────────────────────────────
        cpu_freq = psutil.cpu_freq()
        cpu = {
            "overall_usage": float(psutil.cpu_percent(interval=0.1)),
            "per_core_usage": [float(p) for p in psutil.cpu_percent(percpu=True)],
            "frequency_mhz": float(cpu_freq.current) if cpu_freq else 2400.0,
            "core_count": psutil.cpu_count(logical=True),
            "temperature": 50.0,
        }

        # ── RAM ──────────────────────────────────────────────────────
        vm = psutil.virtual_memory()
        try:
            swap = psutil.swap_memory()
            swap_used_mb = round(swap.used / (1024 * 1024), 2)
        except Exception:
            swap_used_mb = 0.0
        ram = {
            "total_mb": round(vm.total / (1024 * 1024), 2),
            "used_mb": round(vm.used / (1024 * 1024), 2),
            "available_mb": round(vm.available / (1024 * 1024), 2),
            "usage_percent": float(vm.percent),
            "cached_mb": round(getattr(vm, "cached", 0) / (1024 * 1024), 2),
            "swap_used_mb": swap_used_mb,
        }

        # ── Disks ────────────────────────────────────────────────────
        disk_speeds = self.calc_disk_speeds()
        disks = []
        for part in psutil.disk_partitions(all=False):
            try:
                usage = psutil.disk_usage(part.mountpoint)
                dev = part.device.replace("\\", "").replace(":", "").strip()
                spd = disk_speeds.get(dev, {"read_mbps": 0.0, "write_mbps": 0.0})
                disks.append({
                    "drive_name": part.device,
                    "mountpoint": part.mountpoint,
                    "total_gb": round(usage.total / (1024 ** 3), 2),
                    "used_gb": round(usage.used / (1024 ** 3), 2),
                    "free_gb": round(usage.free / (1024 ** 3), 2),
                    "usage_percent": float(usage.percent),
                    "read_speed_mbps": spd["read_mbps"],
                    "write_speed_mbps": spd["write_mbps"],
                })
            except (PermissionError, OSError):
                continue

        # ── Network ──────────────────────────────────────────────────
        networks = self.calc_net_metrics()
        self._prev_snapshot_time = time.time()

        # ── Processes (Filtered & Capped 100%) ────────────────────────
        processes = []
        try:
            all_procs = []
            for p in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent']):
                try:
                    name = p.info['name'] or "unknown"
                    if name in self.exclude_processes:
                        continue
                    cpu_p = min(float(p.info['cpu_percent'] or 0.0), 100.0)
                    all_procs.append({
                        "pid": p.info['pid'],
                        "name": name,
                        "cpu_percent": cpu_p,
                        "memory_percent": float(p.info['memory_percent'] or 0.0),
                    })
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            processes = sorted(all_procs, key=lambda x: x['cpu_percent'], reverse=True)[:6]
        except Exception:
            pass

        # ── System Info ──────────────────────────────────────────────
        system = {
            "os": platform.system(),
            "os_version": platform.version()[:40],
            "hostname": platform.node(),
            "architecture": platform.machine(),
            "uptime_seconds": round(time.time() - psutil.boot_time(), 1),
        }

        return {
            "cpu": cpu,
            "ram": ram,
            "disks": disks[:4],
            "network": networks,
            "processes": processes,
            "system": system,
            "thermals": {"cpu_temp": 50.0, "gpu_temp": None, "disk_temp": 38.0},
        }
