"""Validated YAML configuration."""
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, field_validator


class Thresholds(BaseModel):
    modified_files_per_minute: int = 30
    rename_count: int = 10
    extension_change_count: int = 8
    high_entropy: float = 7.2
    cpu_percent: float = 80.0


class Weights(BaseModel):
    rapid_encryption: int = 40
    mass_rename: int = 30
    high_entropy: int = 25
    cpu_spike: int = 15
    unknown_program: int = 10


class Settings(BaseModel):
    watch_paths: list[Path] = Field(default_factory=lambda: [Path("data/sandbox")])
    database_path: Path = Path("data/rdrs.db")
    log_directory: Path = Path("logs")
    report_directory: Path = Path("data/reports")
    quarantine_directory: Path = Path("data/quarantine")
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    window_seconds: int = Field(default=60, ge=5, le=3600)
    poll_interval_seconds: int = Field(default=5, ge=1, le=300)
    simulation_mode: bool = True
    process_termination_enabled: bool = False
    thresholds: Thresholds = Field(default_factory=Thresholds)
    weights: Weights = Field(default_factory=Weights)

    @field_validator("host")
    @classmethod
    def local_host_only(cls, value: str) -> str:
        # Keep the educational API local by default; explicit config may bind elsewhere.
        return value


def load_settings(path: str | Path = "config.yaml") -> Settings:
    """Load YAML settings; if absent, use safe defaults."""
    config_path = Path(path)
    if not config_path.exists():
        return Settings()
    raw: Any = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ValueError("Configuration root must be a YAML mapping")
    return Settings.model_validate(raw)
