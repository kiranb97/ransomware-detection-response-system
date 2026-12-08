# Ransomware Detection and Response System

RDRS is an educational, defensive monitor for detecting ransomware-like bursts of file activity. It watches only configured directories, records events and process snapshots in SQLite, calculates transparent weighted scores, and exposes a small API and dashboard. Response is simulation-only: evidence is copied to quarantine and no processes are stopped or files altered by the application.

## Requirements

- Python 3.12 or newer
- Git
- Docker / Docker Compose only for the final deployment phase

## Quick start

From this directory, create and activate a virtual environment, then install dependencies:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item config.example.yaml config.yaml
```

Edit `config.yaml` and set `watch_paths` to a directory you are comfortable monitoring. Keep `simulation_mode: true`. Start the monitor, API, and dashboard together:

```powershell
python -m app.main
```

Open <http://127.0.0.1:8000/> for the dashboard and <http://127.0.0.1:8000/docs> for API documentation. Use `python -m app.main --help` for command options. On macOS/Linux, activate with `source .venv/bin/activate`.

## Safe demonstration

Use a dedicated disposable directory such as `data/sandbox`; never point the demo at personal files, shared folders, or another person's computer. With the monitor running and configured to watch `data/sandbox`, run:

```powershell
python scripts/safe_demo.py --directory data/sandbox --count 50
```

The script creates its own text files, replaces their contents with random bytes, and renames them to `.locked`. It touches only its newly created files under the specified sandbox. Review the dashboard, alerts, logs, reports, and `data/quarantine/`. The application copies evidence; it does not delete or modify original evidence files. Clean up the demo directory yourself after stopping the monitor if desired.

## Build phases

1. Configuration, logging, entropy helper
2. Real-time file monitoring
3. SQLite persistence and process snapshots
4. Sliding-window rules
5. Threat scoring, incidents, copied evidence, simulation-only response
6. REST API (`/health`, `/status`, `/alerts`, `/events`, `/reports`, `/scan`, `/settings`)
7. Auto-refreshing dark dashboard
8. JSON and CSV incident reports
9. Unit and pipeline tests (`pytest --cov=app`)
10. Docker deployment (`docker compose up --build`)

## Configuration and data

All paths and rule weights live in `config.yaml` (start from `config.example.yaml`). Runtime SQLite data, logs, generated reports, and quarantine copies go under `data/` and `logs/`. Do not commit secrets, personal data, or real incident evidence.

## Tests

```bash
pytest --cov=app
```

Tests use temporary directories and synthetic events. The optional safe demo is separate from the test suite.

## Limits

This is a learning project, not an endpoint protection product. File entropy and burst heuristics can produce false positives (for example, compression, backups, or software updates), and a quiet or novel attack may evade detection. Review alerts with a human; do not connect automated destructive response.

## Responsible use

Use only on systems and folders you own or are explicitly authorized to monitor. Never write, download, or run malware. Keep simulation mode enabled and process termination disabled.
