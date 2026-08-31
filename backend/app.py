"""
USB-Sentinel FastAPI Backend Application
Exposes REST APIs, WebSockets for real-time alerts, device control, malware scanning, quarantine management, and dashboard serving.
"""

import os
import asyncio
from pathlib import Path
from typing import Optional, List
from contextlib import asynccontextmanager
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, BackgroundTasks, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

from backend.device_monitor import USBDeviceMonitor
from backend.scanner import MalwareScanner
from backend.quarantine import (
    quarantine_file, list_quarantined_files, restore_quarantined_file, delete_quarantined_file, eject_usb_volume
)
from backend.database import (
    get_audit_logs, get_device_policies, set_device_policy, get_settings, update_setting, log_audit_event, get_db_connection
)

# Workspace Paths
BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = BASE_DIR / "frontend"

# Active WebSocket connections
active_connections: List[WebSocket] = []

def notify_ws_clients(event_type: str, device: dict):
    """Thread-safe fire-and-forget WebSocket broadcast. Called from the background
    device-monitor thread (not the main asyncio loop), so it spins up its own
    short-lived event loop for the whole broadcast rather than touching the
    running uvicorn loop directly, and does it once per event instead of once
    per connected client."""
    if not active_connections:
        return
    payload = {"event": event_type, "device": device}
    try:
        asyncio.run(broadcast_ws(payload))
    except Exception as e:
        print(f"[WS Broadcast Error] {e}")

async def broadcast_ws(payload: dict):
    for conn in list(active_connections):
        try:
            await conn.send_json(payload)
        except Exception:
            if conn in active_connections:
                active_connections.remove(conn)

def on_usb_event(event_name: str, device: dict):
    print(f"[USB Event] {event_name}: {device['name']}")

    # Auto-Scan Trigger if enabled
    settings = get_settings()
    auto_scan = settings.get("auto_scan", "true").lower() == "true"
    mount_path = device.get("mount_path")

    if event_name in ["INSERTED", "MOUNTED"] and auto_scan and mount_path:
        scan_id = scanner.scan_path_async(mount_path, callback=on_auto_scan_complete)
        device["auto_scan_id"] = scan_id

    # Broadcast via WS
    notify_ws_clients(f"USB_{event_name}", device)

def on_auto_scan_complete(scan_state):
    settings = get_settings()
    auto_quarantine = settings.get("auto_quarantine", "false").lower() == "true"

    if auto_quarantine and scan_state.get("results"):
        for threat in scan_state["results"]:
            if threat["risk_score"] >= 60:
                quarantine_file(
                    file_path=threat["file_path"],
                    threat_name=threat["threat_indicators"][0] if threat["threat_indicators"] else "USB.Malware.AutoScan",
                    severity=threat["severity"],
                    file_hash=threat["sha256"]
                )

# Initialize background USB monitor and scanner
monitor = USBDeviceMonitor(on_device_event_callback=on_usb_event)
scanner = MalwareScanner()

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    monitor.start_monitoring(poll_interval=2.0)
    log_audit_event("SYSTEM_STARTUP", details="USB-Sentinel Guard service initialized.")
    yield
    # Shutdown
    monitor.stop_monitoring()
    log_audit_event("SYSTEM_SHUTDOWN", details="USB-Sentinel Guard service stopped.")

app = FastAPI(title="USB-Sentinel Guard API", version="1.0.0", lifespan=lifespan)

# WebSockets endpoint
@app.websocket("/ws/events")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    active_connections.append(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        active_connections.remove(websocket)

# Models
class PolicyRequest(BaseModel):
    device_id: str
    name: str
    policy: str
    vendor_id: Optional[str] = None
    product_id: Optional[str] = None
    serial_number: Optional[str] = None
    notes: Optional[str] = ""

class ScanRequest(BaseModel):
    target_path: str

class EjectRequest(BaseModel):
    mount_path: str

class QuarantineActionRequest(BaseModel):
    action: str  # quarantine, restore, delete
    file_path: Optional[str] = None
    quarantine_id: Optional[str] = None
    threat_name: Optional[str] = "USB.Malware.Manual"
    severity: Optional[str] = "MALICIOUS"
    file_hash: Optional[str] = "N/A"

class SettingRequest(BaseModel):
    key: str
    value: str

# API Endpoints
@app.get("/api/stats")
def get_dashboard_stats():
    devices = monitor.get_connected_devices()
    quarantine_list = list_quarantined_files()

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) as total_scans, SUM(threats_found) as total_threats FROM scan_reports")
    row = cursor.fetchone()
    conn.close()

    total_scans = row["total_scans"] if row and row["total_scans"] else 0
    total_threats = row["total_threats"] if row and row["total_threats"] else 0

    badusb_count = sum(1 for d in devices if d.get("badusb_rating") in ["SUSPICIOUS", "MALICIOUS", "CRITICAL"])

    return {
        "connected_devices": len(devices),
        "quarantined_items": len([q for q in quarantine_list if q["status"] == "QUARANTINED"]),
        "badusb_alerts": badusb_count,
        "total_scans": total_scans,
        "total_threats_detected": total_threats,
        "system_status": "PROTECTED" if badusb_count == 0 else "WARNING"
    }

@app.get("/api/devices")
def get_devices():
    return monitor.get_connected_devices()

@app.post("/api/devices/policy")
def update_device_policy(req: PolicyRequest):
    set_device_policy(
        device_id=req.device_id,
        name=req.name,
        policy=req.policy,
        vendor_id=req.vendor_id,
        product_id=req.product_id,
        serial_number=req.serial_number,
        notes=req.notes
    )
    log_audit_event("DEVICE_POLICY_UPDATED", details=f"Set policy '{req.policy}' for device '{req.name}' ({req.device_id}).")
    return {"status": "success", "message": f"Policy for '{req.name}' set to '{req.policy}'."}

@app.post("/api/devices/eject")
def eject_device(req: EjectRequest):
    success, msg = eject_usb_volume(req.mount_path)
    if success:
        return {"status": "success", "message": msg}
    raise HTTPException(status_code=400, detail=msg)

@app.post("/api/scan")
def trigger_scan(req: ScanRequest):
    if not os.path.exists(req.target_path):
        raise HTTPException(status_code=404, detail="Target path does not exist.")
    scan_id = scanner.scan_path_async(req.target_path)
    return {"status": "started", "scan_id": scan_id, "target_path": req.target_path}

@app.get("/api/scan/status/{scan_id}")
def get_scan_status(scan_id: str):
    if scan_id in scanner.active_scans:
        return scanner.active_scans[scan_id]

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM scan_reports WHERE scan_id = ?", (scan_id,))
    row = cursor.fetchone()
    conn.close()

    if row:
        res = dict(row)
        import json
        res["results"] = json.loads(res.get("threat_details", "[]"))
        return res

    raise HTTPException(status_code=404, detail="Scan ID not found.")

@app.get("/api/quarantine")
def get_quarantine():
    return list_quarantined_files()

@app.post("/api/quarantine/action")
def quarantine_action(req: QuarantineActionRequest):
    if req.action == "quarantine":
        if not req.file_path:
            raise HTTPException(status_code=400, detail="file_path required for quarantine action.")
        success, msg = quarantine_file(req.file_path, req.threat_name, req.severity, req.file_hash)
        if success:
            return {"status": "success", "quarantine_id": msg}
        raise HTTPException(status_code=500, detail=msg)

    elif req.action == "restore":
        if not req.quarantine_id:
            raise HTTPException(status_code=400, detail="quarantine_id required.")
        success, msg = restore_quarantined_file(req.quarantine_id)
        if success:
            return {"status": "success", "message": msg}
        raise HTTPException(status_code=500, detail=msg)

    elif req.action == "delete":
        if not req.quarantine_id:
            raise HTTPException(status_code=400, detail="quarantine_id required.")
        success, msg = delete_quarantined_file(req.quarantine_id)
        if success:
            return {"status": "success", "message": msg}
        raise HTTPException(status_code=500, detail=msg)

    raise HTTPException(status_code=400, detail="Invalid action.")

@app.get("/api/audit-logs")
def fetch_audit_logs(limit: int = 100):
    return get_audit_logs(limit=limit)

@app.get("/api/settings")
def fetch_settings():
    return get_settings()

@app.post("/api/settings")
def save_setting(req: SettingRequest):
    update_setting(req.key, req.value)
    log_audit_event("SETTING_UPDATED", details=f"Setting '{req.key}' updated to '{req.value}'.")
    return {"status": "success", "key": req.key, "value": req.value}

# Serve static frontend files
app.mount("/static", StaticFiles(directory=FRONTEND_DIR / "static"), name="static")

@app.get("/")
def serve_dashboard():
    return FileResponse(FRONTEND_DIR / "index.html")
