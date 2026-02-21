"""
System Collector -- Real-time host machine telemetry.
Gathers CPU, RAM, disk, network, and active connection data
from the device where leartho is installed.
"""

import os
import socket
import platform
from datetime import datetime

import psutil


def get_device_info() -> dict:
    """Static device identity info."""
    try:
        hostname = socket.gethostname()
        local_ip = socket.gethostbyname(hostname)
    except Exception:
        hostname = platform.node()
        local_ip = "127.0.0.1"

    return {
        "hostname": hostname,
        "os": f"{platform.system()} {platform.release()}",
        "os_version": platform.version(),
        "arch": platform.machine(),
        "processor": platform.processor() or "N/A",
        "local_ip": local_ip,
        "python": platform.python_version(),
        "user": os.getenv("USERNAME") or os.getenv("USER") or "unknown",
    }


def get_system_metrics() -> dict:
    """Live system resource usage."""
    cpu_pct = psutil.cpu_percent(interval=0)
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage("/") if platform.system() != "Windows" else psutil.disk_usage("C:\\")

    # Network I/O
    net = psutil.net_io_counters()

    return {
        "cpu_percent": cpu_pct,
        "cpu_count": psutil.cpu_count(logical=True),
        "mem_total_gb": round(mem.total / (1024 ** 3), 1),
        "mem_used_gb": round(mem.used / (1024 ** 3), 1),
        "mem_percent": mem.percent,
        "disk_total_gb": round(disk.total / (1024 ** 3), 1),
        "disk_used_gb": round(disk.used / (1024 ** 3), 1),
        "disk_percent": disk.percent,
        "net_sent_mb": round(net.bytes_sent / (1024 ** 2), 1),
        "net_recv_mb": round(net.bytes_recv / (1024 ** 2), 1),
        "boot_time": datetime.fromtimestamp(psutil.boot_time()).strftime("%Y-%m-%d %H:%M"),
        "process_count": len(psutil.pids()),
    }


def get_active_connections(limit: int = 20) -> list[dict]:
    """Get active network connections (ESTABLISHED) on the machine."""
    conns = []
    try:
        for c in psutil.net_connections(kind="inet"):
            if c.status == "ESTABLISHED" and c.raddr:
                try:
                    proc_name = psutil.Process(c.pid).name() if c.pid else "unknown"
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_name = "unknown"

                conns.append({
                    "local": f"{c.laddr.ip}:{c.laddr.port}",
                    "remote": f"{c.raddr.ip}:{c.raddr.port}",
                    "remote_ip": c.raddr.ip,
                    "pid": c.pid or 0,
                    "process": proc_name,
                    "status": c.status,
                })
    except (psutil.AccessDenied, PermissionError):
        pass

    # Sort by remote IP and deduplicate
    seen = set()
    unique = []
    for c in conns:
        key = (c["remote_ip"], c["process"])
        if key not in seen:
            seen.add(key)
            unique.append(c)

    return unique[:limit]


def get_suspicious_processes() -> list[dict]:
    """Flag processes with high resource usage or unusual network activity."""
    procs = []
    try:
        for proc in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent", "connections"]):
            info = proc.info
            cpu = info.get("cpu_percent", 0) or 0
            mem = info.get("memory_percent", 0) or 0

            # Flag if high CPU or memory
            if cpu > 50 or mem > 10:
                procs.append({
                    "pid": info["pid"],
                    "name": info["name"],
                    "cpu": round(cpu, 1),
                    "mem": round(mem, 1),
                })
    except (psutil.AccessDenied, PermissionError):
        pass

    return sorted(procs, key=lambda x: x["cpu"], reverse=True)[:10]
