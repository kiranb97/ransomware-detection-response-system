"""RDRS command line entry point."""
import argparse
import threading
import time

import uvicorn
from loguru import logger

from app.api.main import app, runtime
from app.core.config import load_settings
from app.core.processes import capture_process_snapshot
from app.database.store import Store
from app.detectors.monitor import FileMonitor, MonitorHandler
from app.detectors.rules import DetectionEngine
from app.reports.generate import ReportGenerator


def configure_logging(directory) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    logger.remove()
    for name in ("system", "events", "alerts", "errors", "audit"):
        logger.add(directory / f"{name}.log", rotation="5 MB", retention=5,
                   level="DEBUG" if name == "system" else "INFO",
                   filter=lambda record, n=name: record["extra"].get("kind", "system") == n)
    logger.add(lambda msg: print(msg, end=""), level="INFO")


def run() -> None:
    parser = argparse.ArgumentParser(description="RDRS defensive file activity monitor")
    parser.add_argument("--config", default="config.yaml")
    args = parser.parse_args()
    settings = load_settings(args.config)
    configure_logging(settings.log_directory)
    store = Store(settings.database_path)
    reports = ReportGenerator(settings.report_directory, settings.quarantine_directory)
    engine = DetectionEngine(settings)
    handler = MonitorHandler(settings, store, engine, reports)
    monitor = FileMonitor(settings, handler)
    runtime.settings, runtime.store = settings, store
    monitor.start()

    def process_loop() -> None:
        while True:
            try:
                capture_process_snapshot(store)
                import psutil
                # psutil's aggregate CPU percentage is sampled from the current host.
                engine.set_cpu_percent(psutil.cpu_percent(interval=None))
            except Exception:
                logger.exception("Process snapshot failed")
            time.sleep(settings.poll_interval_seconds)

    thread = threading.Thread(target=process_loop, daemon=True)
    thread.start()
    logger.info("API/dashboard listening at http://{}:{}", settings.host, settings.port)
    try:
        uvicorn.run(app, host=settings.host, port=settings.port, log_level="info")
    finally:
        monitor.stop()


if __name__ == "__main__":
    run()
