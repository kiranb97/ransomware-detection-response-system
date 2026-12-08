"""FastAPI application and simple live dashboard."""
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from app.core.config import Settings
from app.database.store import Store


class Runtime:
    settings: Settings | None = None
    store: Store | None = None
    scan_callback: Any = None


runtime = Runtime()
app = FastAPI(title="RDRS", description="Educational defensive file activity monitor", version="1.0.0")


class ScanRequest(BaseModel):
    path: str | None = None


class SettingsUpdate(BaseModel):
    simulation_mode: bool | None = None
    watch_paths: list[str] | None = None
    thresholds: dict[str, float] | None = None


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/status")
def status() -> dict[str, Any]:
    return runtime.store.status() if runtime.store else {"level": "Normal", "score": 0, "event_count": 0, "alert_count": 0}


@app.get("/alerts")
def alerts(limit: int = 100) -> list[dict[str, Any]]:
    return runtime.store.alerts(max(1, min(limit, 500))) if runtime.store else []


@app.get("/events")
def events(limit: int = 100) -> list[dict[str, Any]]:
    return runtime.store.events(max(1, min(limit, 500))) if runtime.store else []


@app.get("/reports")
def reports() -> list[dict[str, Any]]:
    return runtime.store.incidents() if runtime.store else []


@app.post("/scan")
def scan(request: ScanRequest) -> dict[str, Any]:
    if not runtime.scan_callback:
        return {"status": "monitoring", "message": "Filesystem watcher is active; events are scanned as they arrive."}
    return runtime.scan_callback(request.path)


@app.post("/settings")
def update_settings(update: SettingsUpdate) -> dict[str, Any]:
    if not runtime.settings:
        raise HTTPException(503, "Settings are not initialized")
    if update.simulation_mode is not None:
        # The API cannot disable the safety default.
        if not update.simulation_mode:
            raise HTTPException(400, "Simulation mode must remain enabled")
        runtime.settings.simulation_mode = True
    if update.watch_paths is not None:
        runtime.settings.watch_paths = [Path(p) for p in update.watch_paths]
    if update.thresholds:
        merged = runtime.settings.thresholds.model_dump() | update.thresholds
        runtime.settings.thresholds = type(runtime.settings.thresholds).model_validate(merged)
    return {"status": "updated", "simulation_mode": runtime.settings.simulation_mode,
            "watch_paths": [str(p) for p in runtime.settings.watch_paths],
            "thresholds": runtime.settings.thresholds.model_dump()}


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def dashboard() -> str:
    return """<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width'><title>RDRS Dashboard</title>
<style>body{font:15px system-ui;background:#101722;color:#e7edf5;margin:0;padding:28px}h1{margin:0 0 5px}.muted{color:#91a0b3}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:16px;margin-top:20px}.card{background:#192433;border:1px solid #2a3a4e;border-radius:10px;padding:18px}.level{font-size:30px;font-weight:700}.critical{color:#ff7272}.warning{color:#ffd166}.normal{color:#65d6a5}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:8px;border-bottom:1px solid #304052;word-break:break-word}code{color:#9ed1ff}</style></head>
<body><h1>RDRS</h1><div class='muted'>Ransomware Detection and Response System · simulation only</div><div class='grid'><section class='card'><h2>Current status</h2><div id='level' class='level'>Loading</div><p id='summary'></p><p id='safety' class='muted'></p></section><section class='card'><h2>Recent alerts</h2><div id='alerts'>Loading</div></section><section class='card'><h2>Recent file activity</h2><div id='events'>Loading</div></section><section class='card'><h2>Incidents and reports</h2><div id='reports'>Loading</div></section></div>
<script>async function refresh(){try{let [s,a,e,r]=await Promise.all(['/status','/alerts?limit=10','/events?limit=10','/reports'].map(x=>fetch(x).then(y=>y.json())));let l=document.querySelector('#level');l.textContent=s.level+' · '+s.score+'/100';l.className='level '+s.level.toLowerCase();document.querySelector('#summary').textContent=s.event_count+' events · '+s.alert_count+' alerts';document.querySelector('#safety').textContent='Simulation mode enabled. Evidence is copied; originals are left in place.';document.querySelector('#alerts').innerHTML=a.length?a.map(x=>'<p><b>'+x.level+' '+x.score+'</b> · '+x.reasons.join(', ')+'</p>').join(''):'No alerts';document.querySelector('#events').innerHTML=e.length?'<table><tr><th>Type</th><th>Path</th><th>Entropy</th></tr>'+e.map(x=>'<tr><td>'+x.event_type+'</td><td><code>'+x.path+'</code></td><td>'+(x.entropy??'—')+'</td></tr>').join('')+'</table>':'No events';document.querySelector('#reports').innerHTML=r.length?r.map(x=>'<p>Incident #'+x.id+' · '+x.level+' · '+x.affected_files.length+' files</p>').join(''):'No incidents'}catch(err){console.error(err)}}refresh();setInterval(refresh,3000)</script></body></html>"""
