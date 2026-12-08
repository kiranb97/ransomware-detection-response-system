from datetime import datetime, timezone

from app.core.config import Settings
from app.core.models import FileEvent
from app.detectors.rules import DetectionEngine


def test_high_entropy_scores_warning():
    settings = Settings()
    engine = DetectionEngine(settings)
    event = FileEvent("modified", "sandbox/a.bin", datetime.now(timezone.utc), entropy=7.9)
    result = engine.evaluate(event)
    assert result.signals["high_entropy"]
    assert result.score == settings.weights.high_entropy
    assert result.level == "Normal"


def test_burst_scores_critical():
    settings = Settings()
    settings.thresholds.modified_files_per_minute = 3
    settings.thresholds.rename_count = 2
    settings.thresholds.extension_change_count = 2
    settings.thresholds.high_entropy = 7.0
    engine = DetectionEngine(settings)
    result = None
    for i in range(3):
        result = engine.evaluate(FileEvent("moved", f"sandbox/{i}.locked", datetime.now(timezone.utc),
                                  old_path=f"sandbox/{i}.txt", entropy=7.9))
    assert result is not None
    assert result.level == "Critical"
    assert result.score == 95
