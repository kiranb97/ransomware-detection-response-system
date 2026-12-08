"""Shannon entropy helpers for byte data and files."""
from collections import Counter
from math import log2
from pathlib import Path


def shannon_entropy(data: bytes) -> float:
    """Return byte entropy in bits per byte, from 0 to 8."""
    if not data:
        return 0.0
    size = len(data)
    return -sum((count / size) * log2(count / size) for count in Counter(data).values())


def file_entropy(path: str | Path, sample_size: int = 65536) -> float:
    """Measure entropy from the first sample_size bytes of a file."""
    try:
        with Path(path).open("rb") as stream:
            return shannon_entropy(stream.read(sample_size))
    except (OSError, ValueError):
        return 0.0
