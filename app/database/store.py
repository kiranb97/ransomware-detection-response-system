"""Small SQLite store using SQLAlchemy."""
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import DateTime, Float, Integer, String, Text, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

from app.core.models import Detection, FileEvent


class Base(DeclarativeBase):
    pass


class EventRow(Base):
    __tablename__ = "events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_type: Mapped[str] = mapped_column(String(20))
    path: Mapped[str] = mapped_column(Text)
    old_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    extension: Mapped[str] = mapped_column(String(32), default="")
    entropy: Mapped[float | None] = mapped_column(Float, nullable=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class ProcessRow(Base):
    __tablename__ = "processes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    pid: Mapped[int] = mapped_column(Integer, index=True)
    name: Mapped[str] = mapped_column(String(255))
    cpu_percent: Mapped[float] = mapped_column(Float, default=0)
    memory_percent: Mapped[float] = mapped_column(Float, default=0)
    disk_write_bytes: Mapped[int] = mapped_column(Integer, default=0)
    executable: Mapped[str] = mapped_column(Text, default="")
    parent_pid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class AlertRow(Base):
    __tablename__ = "alerts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    score: Mapped[int] = mapped_column(Integer)
    level: Mapped[str] = mapped_column(String(16))
    reasons_json: Mapped[str] = mapped_column(Text)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class IncidentRow(Base):
    __tablename__ = "incidents"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    score: Mapped[int] = mapped_column(Integer)
    level: Mapped[str] = mapped_column(String(16))
    affected_files_json: Mapped[str] = mapped_column(Text)
    suspect_process_json: Mapped[str] = mapped_column(Text, default="{}")
    reasons_json: Mapped[str] = mapped_column(Text)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class ScoreRow(Base):
    __tablename__ = "scores"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    score: Mapped[int] = mapped_column(Integer)
    level: Mapped[str] = mapped_column(String(16))
    signals_json: Mapped[str] = mapped_column(Text)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class Store:
    def __init__(self, database_path: Path):
        database_path.parent.mkdir(parents=True, exist_ok=True)
        self.engine = create_engine(f"sqlite:///{database_path.as_posix()}", connect_args={"check_same_thread": False})
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(self.engine, expire_on_commit=False)

    @staticmethod
    def _iso(value: datetime | None) -> str | None:
        return value.isoformat() if value else None

    def add_event(self, event: FileEvent) -> None:
        with self.Session.begin() as s:
            s.add(EventRow(event_type=event.event_type, path=event.path, old_path=event.old_path,
                           extension=event.extension, entropy=event.entropy, timestamp=event.timestamp))

    def add_process(self, data: dict[str, Any]) -> None:
        with self.Session.begin() as s:
            s.add(ProcessRow(**data))

    def add_detection(self, detection: Detection) -> int | None:
        now = datetime.now(timezone.utc)
        with self.Session.begin() as s:
            s.add(ScoreRow(score=detection.score, level=detection.level,
                           signals_json=json.dumps(detection.signals), timestamp=now))
            if detection.level == "Normal":
                return None
            alert = AlertRow(score=detection.score, level=detection.level,
                             reasons_json=json.dumps(detection.reasons), timestamp=now)
            s.add(alert)
            if detection.level == "Critical":
                incident = IncidentRow(score=detection.score, level=detection.level,
                    affected_files_json=json.dumps(sorted({e.path for e in detection.events})),
                    reasons_json=json.dumps(detection.reasons), timestamp=now)
                s.add(incident)
                s.flush()
                return incident.id
            return None

    def events(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.Session() as s:
            rows = s.scalars(select(EventRow).order_by(EventRow.id.desc()).limit(limit)).all()
            return [dict(id=r.id, event_type=r.event_type, path=r.path, old_path=r.old_path,
                         extension=r.extension, entropy=r.entropy, timestamp=self._iso(r.timestamp)) for r in rows]

    def alerts(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.Session() as s:
            rows = s.scalars(select(AlertRow).order_by(AlertRow.id.desc()).limit(limit)).all()
            return [dict(id=r.id, score=r.score, level=r.level, reasons=json.loads(r.reasons_json),
                         timestamp=self._iso(r.timestamp)) for r in rows]

    def incidents(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.Session() as s:
            rows = s.scalars(select(IncidentRow).order_by(IncidentRow.id.desc()).limit(limit)).all()
            return [dict(id=r.id, score=r.score, level=r.level,
                         affected_files=json.loads(r.affected_files_json), reasons=json.loads(r.reasons_json),
                         suspect_process=json.loads(r.suspect_process_json), timestamp=self._iso(r.timestamp)) for r in rows]

    def status(self) -> dict[str, Any]:
        with self.Session() as s:
            latest = s.scalar(select(ScoreRow).order_by(ScoreRow.id.desc()).limit(1))
            return {"level": latest.level if latest else "Normal", "score": latest.score if latest else 0,
                    "last_updated": self._iso(latest.timestamp) if latest else None,
                    "event_count": s.query(EventRow).count(), "alert_count": s.query(AlertRow).count()}
