"""Best-effort process snapshots; protected process errors are skipped."""
from datetime import datetime, timezone

import psutil
from loguru import logger

from app.database.store import Store


def capture_process_snapshot(store: Store) -> int:
    saved = 0
    for proc in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent", "exe", "ppid"]):
        try:
            info = proc.info
            io = proc.io_counters()
            store.add_process({"pid": info["pid"], "name": info.get("name") or "unknown",
                               "cpu_percent": float(info.get("cpu_percent") or 0),
                               "memory_percent": float(info.get("memory_percent") or 0),
                               "disk_write_bytes": int(io.write_bytes), "executable": info.get("exe") or "",
                               "parent_pid": info.get("ppid"), "timestamp": datetime.now(timezone.utc)})
            saved += 1
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            continue
    logger.debug("Saved {} process snapshots", saved)
    return saved
