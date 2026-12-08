"""JSON/CSV incident reports and copy-only evidence quarantine."""
import csv
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class ReportGenerator:
    def __init__(self, report_directory: Path, quarantine_directory: Path):
        self.report_directory, self.quarantine_directory = report_directory, quarantine_directory
        report_directory.mkdir(parents=True, exist_ok=True)
        quarantine_directory.mkdir(parents=True, exist_ok=True)

    def create(self, incident: dict[str, Any]) -> tuple[Path, Path]:
        incident_id = incident.get("id", "unknown")
        payload = {**incident, "generated_at": datetime.now(timezone.utc).isoformat(),
                   "recommendations": ["Review affected files and alert context.", "Keep response in simulation mode."]}
        json_path = self.report_directory / f"incident-{incident_id}.json"
        csv_path = self.report_directory / f"incident-{incident_id}.csv"
        json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        with csv_path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["incident_id", "timestamp", "score", "level", "file", "reasons"])
            for file_path in incident.get("affected_files", []):
                writer.writerow([incident_id, incident.get("timestamp"), incident.get("score"),
                                 incident.get("level"), file_path, "; ".join(incident.get("reasons", []))])
        return json_path, csv_path

    def copy_evidence(self, paths: list[str], incident_id: int) -> list[str]:
        destination = self.quarantine_directory / f"incident-{incident_id}"
        destination.mkdir(parents=True, exist_ok=True)
        copied = []
        for raw in paths:
            source = Path(raw)
            if not source.is_file():
                continue
            target = destination / source.name
            if target.exists():
                target = destination / f"{source.stem}-{abs(hash(str(source))):x}{source.suffix}"
            shutil.copy2(source, target)
            copied.append(str(target))
        return copied
