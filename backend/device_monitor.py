"""
USB-Sentinel Device Monitor Subsystem
Handles physical USB device discovery, macOS/Linux hardware inspection, BadUSB HID anomaly detection, and volume auto-mount tracking.
"""

import sys
import os
import json
import subprocess
import time
import threading
import hashlib
import psutil
from pathlib import Path
from backend.rules import BADUSB_HEURISTICS
from backend.database import get_device_policies, log_audit_event


def _stable_id(value: str, prefix: str = "id") -> str:
    """Deterministic short ID for a string, unlike Python's built-in hash()
    which is randomized per-process (PYTHONHASHSEED) and would otherwise
    give the same USB drive a different device_id on every app restart -
    silently orphaning any trust/block policy the user had set for it."""
    digest = hashlib.md5(value.encode("utf-8")).hexdigest()[:8]
    return f"{prefix}_{digest}"


class USBDeviceMonitor:
    def __init__(self, on_device_event_callback=None):
        self.on_device_event_callback = on_device_event_callback
        self._previous_devices = {}
        self._previous_mounts = set()
        self._running = False
        self._thread = None

    def start_monitoring(self, poll_interval=2.0):
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._monitor_loop, args=(poll_interval,), daemon=True)
        self._thread.start()

    def stop_monitoring(self):
        self._running = False

    def _monitor_loop(self, poll_interval):
        while self._running:
            try:
                current_devices = self.get_connected_devices()
                current_mounts = {d.get("mount_path") for d in current_devices if d.get("mount_path")}

                # Detect newly attached devices or mounts
                for dev in current_devices:
                    dev_id = dev["device_id"]
                    mount = dev.get("mount_path")

                    if dev_id not in self._previous_devices:
                        log_audit_event(
                            event_type="USB_DEVICE_INSERTED",
                            details=f"USB Device '{dev['name']}' connected.",
                            device_name=dev["name"],
                            vendor_id=dev.get("vendor_id"),
                            product_id=dev.get("product_id"),
                            serial_number=dev.get("serial_number"),
                            mount_path=mount,
                            severity="INFO" if dev["badusb_rating"] == "CLEAN" else dev["badusb_rating"]
                        )
                        if self.on_device_event_callback:
                            self.on_device_event_callback("INSERTED", dev)

                    elif mount and mount not in self._previous_mounts:
                        log_audit_event(
                            event_type="VOLUME_MOUNTED",
                            details=f"Volume mounted at '{mount}'.",
                            device_name=dev["name"],
                            mount_path=mount,
                            severity="INFO"
                        )
                        if self.on_device_event_callback:
                            self.on_device_event_callback("MOUNTED", dev)

                # Detect removed devices
                for prev_id, prev_dev in list(self._previous_devices.items()):
                    if prev_id not in {d["device_id"] for d in current_devices}:
                        log_audit_event(
                            event_type="USB_DEVICE_REMOVED",
                            details=f"USB Device '{prev_dev['name']}' removed.",
                            device_name=prev_dev["name"],
                            serial_number=prev_dev.get("serial_number"),
                            severity="INFO"
                        )
                        if self.on_device_event_callback:
                            self.on_device_event_callback("REMOVED", prev_dev)

                self._previous_devices = {d["device_id"]: d for d in current_devices}
                self._previous_mounts = current_mounts
            except Exception as e:
                print(f"[DeviceMonitor Error] {e}")

            time.sleep(poll_interval)

    def get_connected_devices(self):
        """Discovers active USB hardware and mounts across OS platforms."""
        policies = get_device_policies()

        if sys.platform == "darwin":
            raw_devices = self._get_macos_usb_devices()
        else:
            raw_devices = self._get_generic_usb_devices()

        # Combine hardware info with active storage partition mounts
        active_mounts = self._get_active_storage_mounts()
        processed_devices = []

        for dev in raw_devices:
            # Map mount path if matching volume name/identifier exists
            dev_mount = None
            dev_size = "N/A"
            dev_fstype = "N/A"

            for mount in active_mounts:
                if mount["volume_name"].lower() in dev["name"].lower() or mount["mount_path"] in dev.get("bsd_name", ""):
                    dev_mount = mount["mount_path"]
                    dev_size = mount["size"]
                    dev_fstype = mount["fstype"]
                    break

            # If it's a mounted storage volume but wasn't mapped yet, assign mount
            if not dev_mount and dev.get("is_storage") and active_mounts:
                for mount in active_mounts:
                    if not any(d.get("mount_path") == mount["mount_path"] for d in processed_devices):
                        dev_mount = mount["mount_path"]
                        dev_size = mount["size"]
                        dev_fstype = mount["fstype"]
                        break

            dev["mount_path"] = dev_mount
            dev["total_size"] = dev_size
            dev["fstype"] = dev_fstype

            # Evaluate BadUSB / Rubber Ducky threat heuristics
            badusb_assessment = self._assess_badusb_risk(dev)
            dev.update(badusb_assessment)

            # Apply Policy (Whitelist / Blacklist)
            dev_policy = policies.get(dev["device_id"], {}).get("policy", "monitored")
            dev["policy"] = dev_policy

            processed_devices.append(dev)

        # Include mounted external volumes that may not have parsed in system_profiler
        for mount in active_mounts:
            if not any(d.get("mount_path") == mount["mount_path"] for d in processed_devices):
                dev_id = _stable_id(mount['mount_path'], "vol")
                dev = {
                    "device_id": dev_id,
                    "name": mount["volume_name"] or "External Storage",
                    "vendor_id": "0x0000",
                    "product_id": "0x0000",
                    "serial_number": "N/A",
                    "manufacturer": "Generic USB",
                    "is_storage": True,
                    "is_hid": False,
                    "interfaces": ["Mass Storage"],
                    "mount_path": mount["mount_path"],
                    "total_size": mount["size"],
                    "fstype": mount["fstype"],
                    "badusb_score": 0,
                    "badusb_rating": "CLEAN",
                    "badusb_threats": [],
                    "policy": policies.get(dev_id, {}).get("policy", "monitored")
                }
                processed_devices.append(dev)

        return processed_devices

    def _get_macos_usb_devices(self):
        devices = []
        try:
            cmd = ["system_profiler", "SPUSBDataType", "-json"]
            res = subprocess.run(cmd, capture_output=True, text=True, check=True)
            data = json.loads(res.stdout)
            usb_tree = data.get("SPUSBDataType", [])
            devices = self._parse_macos_usb_tree(usb_tree)
        except Exception as e:
            print(f"[macOS USB Parse Error] {e}")
        return devices

    def _parse_macos_usb_tree(self, node_list):
        parsed = []
        for node in node_list:
            if isinstance(node, dict):
                # Check if item is a device (contains vendor_id or _name)
                name = node.get("_name", "Unknown USB Device")
                
                # Ignore internal host controllers or hubs unless target device
                is_hub = "hub" in name.lower() or "host controller" in name.lower()

                vendor_id = node.get("vendor_id", "0x0000").split()[0] if node.get("vendor_id") else "0x0000"
                product_id = node.get("product_id", "0x0000").split()[0] if node.get("product_id") else "0x0000"
                serial_num = node.get("serial_num", "N/A")
                manufacturer = node.get("manufacturer", "Generic")

                # Parse Media / Volumes if present
                media = node.get("Media", [])
                has_storage = len(media) > 0 or "storage" in name.lower() or "flash" in name.lower() or "drive" in name.lower()
                has_hid = "keyboard" in name.lower() or "mouse" in name.lower() or "input" in name.lower()

                device_id = f"usb_{vendor_id}_{product_id}_{serial_num}".replace(" ", "_")

                if not is_hub or has_storage or has_hid:
                    parsed.append({
                        "device_id": device_id,
                        "name": name,
                        "vendor_id": vendor_id,
                        "product_id": product_id,
                        "serial_number": serial_num,
                        "manufacturer": manufacturer,
                        "is_storage": has_storage,
                        "is_hid": has_hid,
                        "interfaces": (["Mass Storage"] if has_storage else []) + (["HID Keyboard/Mouse"] if has_hid else []) or ["Generic USB"],
                        "raw_node": {k: v for k, v in node.items() if k != "_items"}
                    })

                # Recursively parse nested items
                if "_items" in node:
                    parsed.extend(self._parse_macos_usb_tree(node["_items"]))
        return parsed

    def _get_generic_usb_devices(self):
        devices = []
        for part in psutil.disk_partitions(all=True):
            if "removable" in part.opts or "usb" in part.opts or part.mountpoint.startswith("/Volumes") or part.mountpoint.startswith("/media"):
                dev_id = _stable_id(part.mountpoint, "dev")
                devices.append({
                    "device_id": dev_id,
                    "name": Path(part.mountpoint).name or "Removable USB Drive",
                    "vendor_id": "0x0000",
                    "product_id": "0x0000",
                    "serial_number": "N/A",
                    "manufacturer": "Generic",
                    "is_storage": True,
                    "is_hid": False,
                    "interfaces": ["Mass Storage"],
                    "mount_path": part.mountpoint,
                    "total_size": "N/A",
                    "fstype": part.fstype
                })
        return devices

    def _get_active_storage_mounts(self):
        mounts = []

        # Resolve the boot volume's device once per call, so we can reliably tell
        # it apart from external volumes by comparing st_dev rather than matching
        # the hardcoded literal "/Volumes/Macintosh HD" - which breaks the instant
        # the boot disk has any other name (a renamed disk, a non-English locale
        # default, multiple internal volumes, etc.) and would otherwise cause the
        # user's own startup disk to be flagged as an external USB device.
        boot_dev = None
        if sys.platform == "darwin":
            try:
                boot_dev = os.stat("/").st_dev
            except Exception:
                boot_dev = None

        for part in psutil.disk_partitions(all=True):
            is_external = False
            mount_path = part.mountpoint

            if sys.platform == "darwin":
                if mount_path.startswith("/Volumes/"):
                    is_boot_volume = False
                    if boot_dev is not None:
                        try:
                            is_boot_volume = os.stat(mount_path).st_dev == boot_dev
                        except Exception:
                            is_boot_volume = False
                    # Fall back to the name check only if we couldn't compare devices
                    if not is_boot_volume and boot_dev is None:
                        is_boot_volume = mount_path == "/Volumes/Macintosh HD"
                    is_external = not is_boot_volume
            else:
                if mount_path.startswith("/media/") or mount_path.startswith("/mnt/") or "removable" in part.opts:
                    is_external = True

            if is_external:
                try:
                    usage = psutil.disk_usage(mount_path)
                    size_gb = f"{usage.total / (1024**3):.1f} GB"
                except Exception:
                    size_gb = "Unknown"

                vol_name = Path(mount_path).name
                mounts.append({
                    "mount_path": mount_path,
                    "volume_name": vol_name,
                    "fstype": part.fstype,
                    "size": size_gb
                })
        return mounts

    def _assess_badusb_risk(self, device):
        score = 0
        threats = []

        is_storage = device.get("is_storage", False)
        is_hid = device.get("is_hid", False)
        vendor_id = device.get("vendor_id", "0x0000")
        manufacturer = device.get("manufacturer", "Generic")

        # Heuristic 1: Rubber Ducky composite device (claims storage AND keyboard)
        if is_storage and is_hid:
            rule = BADUSB_HEURISTICS["STORAGE_AND_HID"]
            score += rule["risk_add"]
            threats.append(rule["description"])

        # Heuristic 2: Missing descriptors
        if vendor_id in ("0x0000", "0x00000000") or manufacturer in ("Generic", "Unknown"):
            rule = BADUSB_HEURISTICS["MISSING_DESCRIPTORS"]
            score += rule["risk_add"]
            threats.append(rule["description"])

        rating = "CLEAN"
        if score >= 60:
            rating = "CRITICAL"
        elif score >= 40:
            rating = "MALICIOUS"
        elif score >= 20:
            rating = "SUSPICIOUS"

        return {
            "badusb_score": score,
            "badusb_rating": rating,
            "badusb_threats": threats
        }
