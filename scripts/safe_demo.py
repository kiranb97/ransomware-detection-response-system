"""Create disposable synthetic file activity in one dedicated sandbox directory."""
import argparse
import os
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path("data/sandbox"))
    parser.add_argument("--count", type=int, default=50)
    args = parser.parse_args()
    if not 1 <= args.count <= 200:
        parser.error("--count must be between 1 and 200")
    sandbox = args.directory.resolve()
    if "sandbox" not in {part.lower() for part in sandbox.parts}:
        parser.error("Refusing to run unless the directory path contains a dedicated 'sandbox' folder")
    sandbox.mkdir(parents=True, exist_ok=True)
    created = []
    for i in range(args.count):
        path = sandbox / f"rdrs_demo_{i:03}.txt"
        if path.exists():
            parser.error(f"Refusing to overwrite existing file: {path}")
        path.write_text("Disposable RDRS demonstration file.\n", encoding="utf-8")
        created.append(path)
    for path in created:
        path.write_bytes(os.urandom(20_000))
        path.rename(path.with_suffix(".locked"))
    print(f"Created and renamed {len(created)} disposable files in {sandbox}")


if __name__ == "__main__":
    main()
