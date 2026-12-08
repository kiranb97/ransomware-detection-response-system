from datetime import datetime, timezone

from app.core.config import Settings
from app.core.models import FileEvent
from app.database.store import Store
from app.detectors.rules import DetectionEngine


def test_critical_detection_is_stored(tmp_path):
    settings = Settings(database_path=tmp_path / "events.db")
    settings.thresholds.modified_files_per_minute = 2
    settings.thresholds.rename_count = 2
    settings.thresholds.extension_change_count = 2
    settings.thresholds.high_entropy = 7.0
    store = Store(settings.database_path)
    engine = DetectionEngine(settings)
    for i in range(2):
        event = FileEvent("moved", f"sandbox/{i}.locked", datetime.now(timezone.utc),
                          old_path=f"sandbox/{i}.txt", entropy=7.9)
        store.add_event(event)
        result = engine.evaluate(event)
    incident_id = store.add_detection(result)
    assert incident_id is not None
    assert store.incidents()[0]["level"] == "Critical"
