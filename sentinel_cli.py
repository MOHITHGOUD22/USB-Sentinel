#!/usr/bin/env python3
"""
USB-Sentinel Command Line Interface (CLI)
Provides terminal tools for listing USB devices, scanning USB volumes, monitoring events, and managing quarantine.
"""

import sys
import os
import argparse
import time
from pathlib import Path

# Add backend directory to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent))

from backend.device_monitor import USBDeviceMonitor
from backend.scanner import MalwareScanner
from backend.quarantine import list_quarantined_files, restore_quarantined_file, delete_quarantined_file, quarantine_file

def cmd_list(args):
    print("\n🔍 Discovering Connected USB Devices & Mounted Volumes...\n")
    monitor = USBDeviceMonitor()
    devices = monitor.get_connected_devices()

    if not devices:
        print("❌ No external USB devices currently connected.")
        return

    print(f"{'DEVICE NAME':<25} {'VID:PID':<12} {'SERIAL':<16} {'MOUNT PATH':<25} {'BADUSB RATING':<15}")
    print("=" * 95)
    for dev in devices:
        mount = dev.get("mount_path") or "Not Mounted"
        rating = dev.get("badusb_rating", "CLEAN")
        print(f"{dev['name'][:24]:<25} {dev['vendor_id']}:{dev['product_id']:<6} {dev['serial_number'][:15]:<16} {mount[:24]:<25} {rating:<15}")
    print("\n")

def cmd_scan(args):
    target_path = args.path
    if not os.path.exists(target_path):
        print(f"❌ Error: Target path '{target_path}' does not exist.")
        sys.exit(1)

    print(f"\n🚀 Starting USB Malware Scan on target: {target_path}")
    scanner = MalwareScanner()
    scan_id = scanner.scan_path_async(target_path)

    while True:
        status = scanner.active_scans.get(scan_id, {})
        prog = status.get("progress", 0)
        scanned = status.get("files_scanned", 0)
        threats = status.get("threats_found", 0)

        sys.stdout.write(f"\rProgress: [{ '=' * (prog // 5):<20} ] {prog}% | Scanned: {scanned} files | Threats Found: {threats}")
        sys.stdout.flush()

        if status.get("status") == "COMPLETED":
            break
        time.sleep(0.3)

    print("\n\n✅ Scan Completed!")
    results = status.get("results", [])

    if not results:
        print("🎉 Target is CLEAN! No malware or suspicious files found.")
    else:
        print(f"\n⚠️ WARNING: Identified {len(results)} threat(s):\n")
        print(f"{'FILENAME':<25} {'RISK SCORE':<12} {'SEVERITY':<12} {'THREAT INDICATORS'}")
        print("=" * 80)
        for r in results:
            indicators = "; ".join(r["threat_indicators"])
            print(f"{r['filename'][:24]:<25} {r['risk_score']:<12} {r['severity']:<12} {indicators}")

        if args.auto_quarantine:
            print("\n🔒 Executing Auto-Quarantine on flagged files...")
            for r in results:
                ok, msg = quarantine_file(r["file_path"], r["threat_indicators"][0], r["severity"], r["sha256"])
                if ok:
                    print(f"  └─ Quarantined: {r['filename']} -> Vault ID: {msg}")
                else:
                    print(f"  └─ Failed to quarantine {r['filename']}: {msg}")

def cmd_monitor(args):
    print("\n🛡️ USB-Sentinel Real-Time Terminal Monitor Active. Press Ctrl+C to stop.\n")

    def on_event(event_type, dev):
        timestamp = time.strftime("%H:%M:%S")
        rating = dev.get("badusb_rating", "CLEAN")
        mount = dev.get("mount_path", "N/A")
        print(f"[{timestamp}] [{event_type}] Device: '{dev['name']}' | Mount: {mount} | BadUSB: {rating}")

    monitor = USBDeviceMonitor(on_device_event_callback=on_event)
    monitor.start_monitoring(poll_interval=2.0)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping monitor...")
        monitor.stop_monitoring()

def cmd_quarantine(args):
    if args.action == "list":
        items = list_quarantined_files()
        active = [i for i in items if i["status"] == "QUARANTINED"]

        print(f"\n🔒 Quarantine Vault ({len(active)} active item(s))\n")
        if not active:
            print("Vault is empty.")
            return

        print(f"{'VAULT ID':<12} {'THREAT NAME':<25} {'ORIGINAL PATH':<40} {'DATE'}")
        print("=" * 90)
        for q in active:
            print(f"{q['quarantine_id']:<12} {q['threat_name'][:24]:<25} {q['original_path'][:39]:<40} {q['quarantined_at'][:19]}")

    elif args.action == "restore":
        if not args.id:
            print("❌ Error: Specify --id <quarantine_id>")
            return
        ok, msg = restore_quarantined_file(args.id)
        print(f"Restore Result: {msg}")

    elif args.action == "delete":
        if not args.id:
            print("❌ Error: Specify --id <quarantine_id>")
            return
        ok, msg = delete_quarantined_file(args.id)
        print(f"Delete Result: {msg}")

def main():
    parser = argparse.ArgumentParser(description="USB-Sentinel CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # List
    p_list = subparsers.add_parser("list", help="List connected USB devices")
    p_list.set_defaults(func=cmd_list)

    # Scan
    p_scan = subparsers.add_parser("scan", help="Scan a USB path for malware")
    p_scan.add_argument("--path", required=True, help="Target path to scan")
    p_scan.add_argument("--auto-quarantine", action="store_true", help="Automatically quarantine malicious files")
    p_scan.set_defaults(func=cmd_scan)

    # Monitor
    p_mon = subparsers.add_parser("monitor", help="Continuous background USB monitor")
    p_mon.set_defaults(func=cmd_monitor)

    # Quarantine
    p_q = subparsers.add_parser("quarantine", help="Manage quarantine vault")
    p_q.add_argument("action", choices=["list", "restore", "delete"])
    p_q.add_argument("--id", help="Quarantine ID")
    p_q.set_defaults(func=cmd_quarantine)

    args = parser.parse_args()
    args.func(args)

if __name__ == "__main__":
    main()
