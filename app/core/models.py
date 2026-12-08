"""Shared event and scoring data structures."""
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class FileEvent:
    event_type: str
    path: str
    timestamp: datetime = field(default_factory=utcnow)
    old_path: str | None = None
    entropy: float | None = None
    is_directory: bool = False

    @property
    def extension(self) -> str:
        return Path(self.path).suffix.lower()

    @property
    def extension_changed(self) -> bool:
        return bool(self.old_path and Path(self.old_path).suffix.lower() != self.extension)


@dataclass
class Detection:
    score: int
    level: str
    signals: dict[str, bool]
    reasons: list[str]
    events: list[FileEvent]
