"""
USB-Sentinel Database Manager
Handles SQLite storage for device logs, scan reports, whitelists, and system settings.
"""

import os
import sqlite3
import json
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_DIR = Path.home() / ".usb_sentinel"
try:
    DB_DIR.mkdir(parents=True, exist_ok=True)
except Exception:
    DB_DIR = BASE_DIR / ".usb_sentinel"
    DB_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = DB_DIR / "sentinel.db"

def get_db_connection():
    DB_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()

    # Audit Logs
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            event_type TEXT NOT NULL,
            device_name TEXT,
            vendor_id TEXT,
            product_id TEXT,
            serial_number TEXT,
            mount_path TEXT,
            details TEXT,
            severity TEXT DEFAULT 'INFO'
        )
    """)

    # Device Trust / Whitelist
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS device_policy (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            vendor_id TEXT,
            product_id TEXT,
            serial_number TEXT,
            policy TEXT DEFAULT 'trusted', -- trusted, blocked, monitored
            notes TEXT,
            updated_at TEXT NOT NULL
        )
    """)

    # Scan Reports
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id TEXT UNIQUE NOT NULL,
            target_path TEXT NOT NULL,
            start_time TEXT NOT NULL,
            end_time TEXT,
            files_scanned INTEGER DEFAULT 0,
            threats_found INTEGER DEFAULT 0,
            threat_details TEXT, -- JSON
            status TEXT DEFAULT 'IN_PROGRESS'
        )
    """)

    # Quarantined Files
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS quarantine_vault (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            quarantine_id TEXT UNIQUE NOT NULL,
            original_path TEXT NOT NULL,
            quarantine_path TEXT NOT NULL,
            file_hash TEXT NOT NULL,
            threat_name TEXT NOT NULL,
            severity TEXT NOT NULL,
            quarantined_at TEXT NOT NULL,
            status TEXT DEFAULT 'QUARANTINED' -- QUARANTINED, RESTORED, DELETED
        )
    """)

    # Settings
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
    """)

    # Default settings
    default_settings = {
        "auto_scan": "true",
        "auto_quarantine": "false",
        "virustotal_api_key": "",
        "entropy_threshold": "7.5",
        "risk_threshold": "60"
    }

    for key, value in default_settings.items():
        cursor.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (key, value))

    conn.commit()
    conn.close()

def log_audit_event(event_type, details="", device_name=None, vendor_id=None, product_id=None, serial_number=None, mount_path=None, severity="INFO"):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO audit_logs (timestamp, event_type, device_name, vendor_id, product_id, serial_number, mount_path, details, severity)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        datetime.now().isoformat(),
        event_type,
        device_name,
        vendor_id,
        product_id,
        serial_number,
        mount_path,
        json.dumps(details) if isinstance(details, (dict, list)) else str(details),
        severity
    ))
    conn.commit()
    conn.close()

def get_audit_logs(limit=100):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]

def set_device_policy(device_id, name, policy, vendor_id=None, product_id=None, serial_number=None, notes=""):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO device_policy (device_id, name, vendor_id, product_id, serial_number, policy, notes, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(device_id) DO UPDATE SET
            policy=excluded.policy,
            notes=excluded.notes,
            updated_at=excluded.updated_at
    """, (device_id, name, vendor_id, product_id, serial_number, policy, notes, datetime.now().isoformat()))
    conn.commit()
    conn.close()

def get_device_policies():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM device_policy")
    rows = cursor.fetchall()
    conn.close()
    return {r["device_id"]: dict(r) for r in rows}

def get_settings():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT key, value FROM settings")
    rows = cursor.fetchall()
    conn.close()
    return {r["key"]: r["value"] for r in rows}

def update_setting(key, value):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, str(value)))
    conn.commit()
    conn.close()

init_db()
