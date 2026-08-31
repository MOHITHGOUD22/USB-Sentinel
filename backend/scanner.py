"""
USB-Sentinel Malware & Threat Scanner Engine
Performs multi-engine file analysis, static heuristics, entropy checks, signature matching, and VirusTotal lookup.
"""

import os
import re
import math
import hashlib
import json
import uuid
import requests
import threading
from pathlib import Path
from datetime import datetime

from backend.rules import (
    HIGH_RISK_EXTENSIONS, SUSPICIOUS_DOC_EXTENSIONS, SUSPICIOUS_DOUBLE_EXTENSIONS,
    SUSPICIOUS_FILENAMES, SIGNATURE_PATTERNS, KNOWN_MALWARE_HASHES
)
from backend.database import get_settings, log_audit_event, get_db_connection

class MalwareScanner:
    def __init__(self):
        self.active_scans = {}

    def scan_path_async(self, target_path, scan_id=None, callback=None):
        if not scan_id:
            scan_id = str(uuid.uuid4())[:8]

        scan_info = {
            "scan_id": scan_id,
            "target_path": str(target_path),
            "status": "RUNNING",
            "progress": 0,
            "files_scanned": 0,
            "threats_found": 0,
            "results": [],
            "start_time": datetime.now().isoformat()
        }

        self.active_scans[scan_id] = scan_info
        thread = threading.Thread(target=self._execute_scan, args=(scan_id, target_path, callback), daemon=True)
        thread.start()
        return scan_id

    def _execute_scan(self, scan_id, target_path, callback):
        scan_state = self.active_scans[scan_id]
        path_obj = Path(target_path)

        if not path_obj.exists():
            scan_state["status"] = "FAILED"
            scan_state["error"] = "Target path does not exist."
            return

        files_to_scan = []
        if path_obj.is_file():
            files_to_scan.append(path_obj)
        else:
            for root, _, files in os.walk(target_path):
                for f in files:
                    files_to_scan.append(Path(root) / f)

        total_files = len(files_to_scan)
        threat_results = []

        log_audit_event(
            event_type="SCAN_STARTED",
            details=f"Started scan ID {scan_id} on target '{target_path}'. Total files: {total_files}.",
            mount_path=str(target_path)
        )

        for idx, file_p in enumerate(files_to_scan):
            try:
                result = self.analyze_file(file_p)
                if result["risk_score"] > 0:
                    threat_results.append(result)
                    scan_state["threats_found"] += 1
            except Exception as e:
                print(f"[Scan File Error] {file_p}: {e}")

            scan_state["files_scanned"] += 1
            scan_state["progress"] = int(((idx + 1) / max(total_files, 1)) * 100)

        scan_state["status"] = "COMPLETED"
        scan_state["results"] = threat_results
        scan_state["end_time"] = datetime.now().isoformat()

        log_audit_event(
            event_type="SCAN_COMPLETED",
            details=f"Scan ID {scan_id} completed. Scanned: {scan_state['files_scanned']} files, Threats Found: {scan_state['threats_found']}.",
            mount_path=str(target_path),
            severity="MALICIOUS" if scan_state['threats_found'] > 0 else "INFO"
        )

        # Record to database
        self._record_scan_to_db(scan_state)

        if callback:
            callback(scan_state)

    def analyze_file(self, file_path):
        path = Path(file_path)
        filename = path.name.lower()
        ext = path.suffix.lower()

        risk_score = 0
        threat_indicators = []
        severity = "CLEAN"

        # Calculate File Hashes
        md5_hash, sha256_hash = self._calculate_hashes(file_path)

        # 1. Signature Hash Database Check
        hash_match = KNOWN_MALWARE_HASHES.get(md5_hash) or KNOWN_MALWARE_HASHES.get(sha256_hash)

        if hash_match and hash_match['severity'] == 'CLEAN':
            # Known-good signature (e.g. the SHA256 of an empty file) - trust it and
            # skip every other heuristic instead of letting risk_score get overwritten
            # to CRITICAL by the score-based severity re-classification below.
            return {
                "file_path": str(file_path),
                "filename": path.name,
                "file_size": os.path.getsize(file_path) if os.path.exists(file_path) else 0,
                "md5": md5_hash,
                "sha256": sha256_hash,
                "entropy": 0.0,
                "risk_score": 0,
                "severity": "CLEAN",
                "threat_indicators": [f"Known-Clean Signature Match: {hash_match['name']}"]
            }
        elif hash_match:
            risk_score += 100
            threat_indicators.append(f"Known Malware Signature Match: {hash_match['name']}")
            severity = hash_match['severity']

        # 2. VirusTotal Hash Check (if enabled)
        vt_result = self._check_virustotal(sha256_hash)
        if vt_result and vt_result.get("positives", 0) > 0:
            risk_score += min(vt_result["positives"] * 20, 100)
            threat_indicators.append(f"VirusTotal Detection: Flagged by {vt_result['positives']}/{vt_result['total']} engines.")
            severity = "CRITICAL" if vt_result["positives"] > 3 else "MALICIOUS"

        # 3. Double Extension Heuristics
        full_name = path.name
        for dbl_ext in SUSPICIOUS_DOUBLE_EXTENSIONS:
            if full_name.lower().endswith("." + dbl_ext):
                risk_score += 45
                threat_indicators.append(f"Suspicious Double Extension: '{full_name}' hides an executable extension.")
                if severity == "CLEAN": severity = "MALICIOUS"

        # 4. Autorun & Shortcut Hijacking
        if filename == "autorun.inf":
            risk_score += 50
            threat_indicators.append("Autorun Configuration File: USB auto-execution script detected.")
            if severity == "CLEAN": severity = "MALICIOUS"
            # Analyze autorun contents
            content_triggers = self._scan_text_file(path)
            for trig in content_triggers:
                risk_score += trig["score"]
                threat_indicators.append(f"Autorun Payload Trigger: {trig['name']}")

        elif filename in SUSPICIOUS_FILENAMES:
            risk_score += 35
            threat_indicators.append(f"Suspicious USB Worm Filename: '{filename}' commonly used by malware.")
            if severity == "CLEAN": severity = "SUSPICIOUS"

        # 5. High-Risk Extension & Document Macro Check
        if ext in HIGH_RISK_EXTENSIONS:
            risk_score += 20
            threat_indicators.append(f"Executable / Binary Extension: High risk file type '{ext}'.")
            if severity == "CLEAN": severity = "SUSPICIOUS"

        elif ext in SUSPICIOUS_DOC_EXTENSIONS:
            risk_score += 25
            threat_indicators.append(f"Macro-Enabled Document: Contains potential automated macro payload '{ext}'.")
            if severity == "CLEAN": severity = "SUSPICIOUS"

        # 6. Hidden / System File Abuse
        if filename.startswith(".") or (os.name == "nt" and self._is_hidden_win(file_path)):
            if ext in HIGH_RISK_EXTENSIONS or filename in SUSPICIOUS_FILENAMES:
                risk_score += 30
                threat_indicators.append(f"Hidden Executable File: Stealth file disguise detected.")
                if severity == "CLEAN": severity = "MALICIOUS"

        # 7. Entropy Analysis (Ransomware / Encrypted Payload Detection)
        file_size = os.path.getsize(file_path) if os.path.exists(file_path) else 0
        entropy = self._calculate_entropy(file_path)

        settings = get_settings()
        entropy_threshold = float(settings.get("entropy_threshold", 7.5))

        if file_size > 1024 and entropy > entropy_threshold:
            risk_score += 25
            threat_indicators.append(f"High Entropy (Shannon: {entropy:.2f}): Encrypted, packed binary, or ransomware payload.")
            if severity == "CLEAN": severity = "SUSPICIOUS"

        # 8. Content Signature Patterns (for text/script files)
        if file_size > 0 and file_size < 5 * 1024 * 1024:  # Scan files < 5MB
            script_triggers = self._scan_file_content(path)
            for trig in script_triggers:
                risk_score += trig["score"]
                threat_indicators.append(f"Content Pattern Match: {trig['name']}")
                if trig["severity"] in ["MALICIOUS", "CRITICAL"] and severity in ["CLEAN", "SUSPICIOUS"]:
                    severity = trig["severity"]

        # Cap score & determine final severity
        risk_score = min(risk_score, 100)
        if risk_score >= 80:
            severity = "CRITICAL"
        elif risk_score >= 50:
            severity = "MALICIOUS"
        elif risk_score >= 25:
            severity = "SUSPICIOUS"

        return {
            "file_path": str(file_path),
            "filename": path.name,
            "file_size": file_size,
            "md5": md5_hash,
            "sha256": sha256_hash,
            "entropy": round(entropy, 2),
            "risk_score": risk_score,
            "severity": severity,
            "threat_indicators": threat_indicators
        }

    def _calculate_hashes(self, file_path):
        md5 = hashlib.md5()
        sha256 = hashlib.sha256()
        try:
            with open(file_path, "rb") as f:
                while chunk := f.read(65536):
                    md5.update(chunk)
                    sha256.update(chunk)
            return md5.hexdigest(), sha256.hexdigest()
        except Exception:
            return "ERR", "ERR"

    def _calculate_entropy(self, file_path):
        try:
            with open(file_path, "rb") as f:
                data = f.read(1024 * 1024)  # Read first 1MB for speed
            if not data:
                return 0.0
            byte_counts = [0] * 256
            for b in data:
                byte_counts[b] += 1
            entropy = 0.0
            length = len(data)
            for count in byte_counts:
                if count == 0:
                    continue
                p = count / length
                entropy -= p * math.log2(p)
            return entropy
        except Exception:
            return 0.0

    def _scan_file_content(self, file_path):
        triggers = []
        try:
            with open(file_path, "r", errors="ignore") as f:
                content = f.read(500000)  # Scan first 500KB text
            for pattern_def in SIGNATURE_PATTERNS:
                if re.search(pattern_def["pattern"], content):
                    triggers.append(pattern_def)
        except Exception:
            pass
        return triggers

    def _scan_text_file(self, file_path):
        return self._scan_file_content(file_path)

    def _check_virustotal(self, file_hash):
        settings = get_settings()
        api_key = settings.get("virustotal_api_key", "").strip()
        if not api_key or file_hash == "ERR":
            return None
        try:
            url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
            headers = {"x-apikey": api_key}
            resp = requests.get(url, headers=headers, timeout=3)
            if resp.status_code == 200:
                data = resp.json()
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                return {
                    "positives": stats.get("malicious", 0),
                    "total": sum(stats.values())
                }
        except Exception:
            pass
        return None

    def _is_hidden_win(self, filepath):
        try:
            import ctypes
            attrs = ctypes.windll.kernel32.GetFileAttributesW(str(filepath))
            return bool(attrs & 2)
        except Exception:
            return False

    def _record_scan_to_db(self, scan_state):
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO scan_reports (scan_id, target_path, start_time, end_time, files_scanned, threats_found, threat_details, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                scan_state["scan_id"],
                scan_state["target_path"],
                scan_state["start_time"],
                scan_state["end_time"],
                scan_state["files_scanned"],
                scan_state["threats_found"],
                json.dumps(scan_state["results"]),
                scan_state["status"]
            ))
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"[DB Record Scan Error] {e}")
