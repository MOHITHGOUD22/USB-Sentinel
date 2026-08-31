"""
USB-Sentinel Quarantine & Remediation Subsystem
Safely isolates detected malware into an encrypted/disabled quarantine vault and provides safe USB ejection.
"""

import os
import sys
import shutil
import json
import uuid
import subprocess
from pathlib import Path
from datetime import datetime
from backend.database import get_db_connection, log_audit_event

BASE_DIR = Path(__file__).resolve().parent.parent
QUARANTINE_DIR = Path.home() / ".usb_sentinel" / "quarantine"
try:
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
except Exception:
    QUARANTINE_DIR = BASE_DIR / ".usb_sentinel" / "quarantine"
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)

def quarantine_file(file_path, threat_name="USB.Malware.Generic", severity="MALICIOUS", file_hash="N/A"):
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)

    src = Path(file_path)
    if not src.exists():
        return False, "File does not exist."

    q_id = f"q_{uuid.uuid4().hex[:10]}"
    folder = QUARANTINE_DIR / q_id
    folder.mkdir(parents=True, exist_ok=True)

    dest_filename = f"{src.name}.disabled"
    dest_path = folder / dest_filename

    try:
        # Move file to quarantine vault
        shutil.move(str(src), str(dest_path))

        # Save metadata manifest
        manifest = {
            "quarantine_id": q_id,
            "original_path": str(src),
            "quarantine_path": str(dest_path),
            "file_hash": file_hash,
            "threat_name": threat_name,
            "severity": severity,
            "quarantined_at": datetime.now().isoformat()
        }

        with open(folder / "manifest.json", "w") as f:
            json.dump(manifest, f, indent=2)

        # Database record
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO quarantine_vault (quarantine_id, original_path, quarantine_path, file_hash, threat_name, severity, quarantined_at, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'QUARANTINED')
        """, (q_id, str(src), str(dest_path), file_hash, threat_name, severity, manifest["quarantined_at"]))
        conn.commit()
        conn.close()

        log_audit_event(
            event_type="FILE_QUARANTINED",
            details=f"File '{src.name}' moved to quarantine vault ({q_id}). Threat: {threat_name}.",
            mount_path=str(src),
            severity="MALICIOUS"
        )

        return True, q_id
    except Exception as e:
        log_audit_event(
            event_type="QUARANTINE_FAILED",
            details=f"Failed to quarantine '{src}': {e}",
            severity="CRITICAL"
        )
        return False, str(e)

def list_quarantined_files():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM quarantine_vault ORDER BY id DESC")
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]

def restore_quarantined_file(quarantine_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM quarantine_vault WHERE quarantine_id = ?", (quarantine_id,))
    row = cursor.fetchone()

    if not row:
        conn.close()
        return False, "Quarantine record not found."

    record = dict(row)
    q_path = Path(record["quarantine_path"])
    orig_path = Path(record["original_path"])

    if not q_path.exists():
        conn.close()
        return False, "Quarantined file missing from vault."

    try:
        orig_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(q_path), str(orig_path))

        # Cleanup folder
        folder = q_path.parent
        if folder.exists():
            shutil.rmtree(folder)

        cursor.execute("UPDATE quarantine_vault SET status = 'RESTORED' WHERE quarantine_id = ?", (quarantine_id,))
        conn.commit()
        conn.close()

        log_audit_event(
            event_type="FILE_RESTORED",
            details=f"Quarantined file '{orig_path.name}' restored to original location.",
            mount_path=str(orig_path),
            severity="INFO"
        )
        return True, "File restored successfully."
    except Exception as e:
        conn.close()
        return False, f"Restore failed: {e}"

def delete_quarantined_file(quarantine_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM quarantine_vault WHERE quarantine_id = ?", (quarantine_id,))
    row = cursor.fetchone()

    if not row:
        conn.close()
        return False, "Quarantine record not found."

    record = dict(row)
    folder = Path(record["quarantine_path"]).parent

    try:
        if folder.exists():
            shutil.rmtree(folder)

        cursor.execute("UPDATE quarantine_vault SET status = 'DELETED' WHERE quarantine_id = ?", (quarantine_id,))
        conn.commit()
        conn.close()

        log_audit_event(
            event_type="FILE_PERMANENTLY_DELETED",
            details=f"Quarantined file ({quarantine_id}) permanently destroyed.",
            severity="INFO"
        )
        return True, "File deleted permanently."
    except Exception as e:
        conn.close()
        return False, f"Delete failed: {e}"

def eject_usb_volume(mount_path):
    """Safely unmounts/ejects attached USB storage drive."""
    if not mount_path:
        return False, "No mount path provided."

    try:
        if sys.platform == "darwin":
            cmd = ["diskutil", "unmount", mount_path]
            res = subprocess.run(cmd, capture_output=True, text=True)
            if res.returncode == 0:
                log_audit_event(event_type="USB_EJECTED", details=f"Successfully unmounted USB volume at '{mount_path}'.", mount_path=mount_path)
                return True, "Volume unmounted successfully."
            else:
                # Force unmount if busy
                cmd_force = ["diskutil", "unmount", "force", mount_path]
                res_f = subprocess.run(cmd_force, capture_output=True, text=True)
                if res_f.returncode == 0:
                    log_audit_event(event_type="USB_EJECTED", details=f"Force unmounted USB volume at '{mount_path}'.", mount_path=mount_path)
                    return True, "Volume force-unmounted successfully."
                return False, res.stderr or res.stdout
        else:
            cmd = ["umount", mount_path]
            res = subprocess.run(cmd, capture_output=True, text=True)
            if res.returncode == 0:
                log_audit_event(event_type="USB_EJECTED", details=f"Unmounted volume at '{mount_path}'.", mount_path=mount_path)
                return True, "Volume unmounted successfully."
            return False, res.stderr or res.stdout
    except Exception as e:
        return False, str(e)
