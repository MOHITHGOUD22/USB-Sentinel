"""
Unit & Integration Tests for USB-Sentinel Backend APIs & Malware Scanner
"""

import os
import pytest
from pathlib import Path
from fastapi.testclient import TestClient

from backend.app import app
from backend.scanner import MalwareScanner
from backend.device_monitor import USBDeviceMonitor
from backend.quarantine import quarantine_file, restore_quarantined_file, list_quarantined_files

client = TestClient(app)

def test_stats_endpoint():
    response = client.get("/api/stats")
    assert response.status_code == 200
    data = response.json()
    assert "connected_devices" in data
    assert "quarantined_items" in data
    assert "badusb_alerts" in data
    assert "system_status" in data

def test_devices_endpoint():
    response = client.get("/api/devices")
    assert response.status_code == 200
    devices = response.json()
    assert isinstance(devices, list)

def test_settings_endpoint():
    response = client.get("/api/settings")
    assert response.status_code == 200
    settings = response.json()
    assert "auto_scan" in settings

    # Test update setting
    update_res = client.post("/api/settings", json={"key": "test_key", "value": "test_val"})
    assert update_res.status_code == 200
    assert update_res.json()["value"] == "test_val"

def test_scanner_heuristics(tmp_path):
    # Create test malicious file
    bad_file = tmp_path / "invoice.pdf.exe"
    bad_file.write_text("cmd.exe /c start /b powershell -w hidden -enc ABC")

    scanner = MalwareScanner()
    result = scanner.analyze_file(bad_file)

    assert result["risk_score"] > 50
    assert result["severity"] in ["MALICIOUS", "CRITICAL"]
    assert any("Double Extension" in ind for ind in result["threat_indicators"])

def test_quarantine_cycle(tmp_path):
    target = tmp_path / "virus_sample.vbs"
    target.write_text("WScript.CreateObject('WScript.Shell')")

    # 1. Quarantine
    success, q_id = quarantine_file(str(target), threat_name="Test.VBS.Malware", severity="MALICIOUS")
    assert success is True
    assert q_id.startswith("q_")
    assert not target.exists()

    # 2. List
    vault = list_quarantined_files()
    assert any(q["quarantine_id"] == q_id for q in vault)

    # 3. Restore
    res_ok, msg = restore_quarantined_file(q_id)
    assert res_ok is True
    assert target.exists()
