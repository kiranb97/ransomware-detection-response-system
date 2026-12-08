"""Watchdog filesystem observer and event processing."""
from pathlib import Path

from loguru import logger
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from app.core.entropy import file_entropy
from app.core.models import FileEvent
from app.core.config import Settings
from app.database.store import Store
from app.detectors.rules import DetectionEngine
from app.reports.generate import ReportGenerator


class MonitorHandler(FileSystemEventHandler):
    def __init__(self, settings: Settings, store: Store, engine: DetectionEngine, reports: ReportGenerator):
        self.settings, self.store, self.engine, self.reports = settings, store, engine, reports

    def on_any_event(self, raw: FileSystemEvent) -> None:
        if raw.is_directory or raw.event_type not in {"created", "modified", "deleted", "moved"}:
            return
        path = raw.dest_path if raw.event_type == "moved" else raw.src_path
        entropy = file_entropy(path) if raw.event_type in {"created", "modified", "moved"} and Path(path).is_file() else None
        event = FileEvent(raw.event_type, str(path), old_path=getattr(raw, "src_path", None) if raw.event_type == "moved" else None,
                          entropy=entropy)
        try:
            self.store.add_event(event)
            detection = self.engine.evaluate(event)
            incident_id = self.store.add_detection(detection)
            if detection.level != "Normal":
                logger.bind(kind="alert").warning("{} score={} reasons={}", detection.level, detection.score, detection.reasons)
            if incident_id:
                incident = next((i for i in self.store.incidents() if i["id"] == incident_id), None)
                if incident:
                    self.reports.create(incident)
                    self.reports.copy_evidence(incident["affected_files"], incident_id)
                logger.bind(kind="audit").warning("Critical incident {} recorded; response remains simulated", incident_id)
        except Exception:
            logger.exception("Failed to process filesystem event")


class FileMonitor:
    def __init__(self, settings: Settings, handler: MonitorHandler):
        self.settings, self.handler = settings, handler
        self.observer = Observer()

    def start(self) -> None:
        for folder in self.settings.watch_paths:
            folder.mkdir(parents=True, exist_ok=True)
            self.observer.schedule(self.handler, str(folder.resolve()), recursive=True)
        self.observer.start()
        logger.info("Monitoring {}", [str(p) for p in self.settings.watch_paths])

    def stop(self) -> None:
        self.observer.stop()
        self.observer.join(timeout=5)
