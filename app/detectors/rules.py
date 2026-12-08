"""Sliding window signal evaluation and weighted scoring."""
from datetime import datetime, timedelta, timezone

from app.core.config import Settings
from app.core.models import Detection, FileEvent


class DetectionEngine:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.events: list[FileEvent] = []
        self.cpu_percent = 0.0

    def set_cpu_percent(self, value: float) -> None:
        self.cpu_percent = max(0.0, value)

    def evaluate(self, event: FileEvent) -> Detection:
        now = event.timestamp or datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=self.settings.window_seconds)
        self.events = [e for e in self.events if e.timestamp >= cutoff]
        self.events.append(event)
        changes = [e for e in self.events if e.event_type in {"modified", "created", "moved"}]
        renames = [e for e in self.events if e.event_type == "moved"]
        ext_changes = [e for e in renames if e.extension_changed]
        avg_entropy = sum(e.entropy or 0 for e in changes if e.entropy is not None) / max(1, len([e for e in changes if e.entropy is not None]))
        t, w = self.settings.thresholds, self.settings.weights
        signals = {
            "rapid_encryption": len(changes) >= t.modified_files_per_minute,
            "mass_rename": len(renames) >= t.rename_count or len(ext_changes) >= t.extension_change_count,
            "high_entropy": avg_entropy >= t.high_entropy,
            "cpu_spike": self.cpu_percent >= t.cpu_percent,
            "unknown_program": False,
        }
        score = min(100, sum(getattr(w, name) for name, active in signals.items() if active))
        level = "Critical" if score >= 70 else "Warning" if score >= 40 else "Normal"
        reasons = [f"{name.replace('_', ' ')} detected (+{getattr(w, name)})" for name, active in signals.items() if active]
        return Detection(score, level, signals, reasons, list(self.events))
