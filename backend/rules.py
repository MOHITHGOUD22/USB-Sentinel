"""
USB-Sentinel Malware & Threat Detection Rules
Contains heuristic rules, dangerous extension definitions, signature patterns, and threat scoring constants.
"""

# High-risk file extensions typically associated with USB malware / execution
HIGH_RISK_EXTENSIONS = {
    ".exe", ".scr", ".vbs", ".vbe", ".ps1", ".bat", ".cmd", ".hta", ".wsf", ".wsh",
    ".dll", ".cpl", ".sys", ".drv", ".pif", ".application", ".gadget", ".msp", ".com",
    ".elf", ".bin", ".iso", ".img", ".vhd", ".dmg"
}

# Suspicious script / macro document extensions
SUSPICIOUS_DOC_EXTENSIONS = {
    ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".xlam", ".iqy"
}

# Double extension patterns (e.g., invoice.pdf.exe)
SUSPICIOUS_DOUBLE_EXTENSIONS = {
    "pdf.exe", "jpg.exe", "png.exe", "doc.exe", "docx.exe", "xls.exe", "xlsx.exe",
    "txt.exe", "zip.exe", "pdf.vbs", "doc.vbs", "jpg.scr", "png.scr", "txt.vbs",
    "pdf.ps1", "doc.ps1", "pdf.bat", "txt.pif"
}

# Suspicious filenames commonly used by USB worms & Trojans
SUSPICIOUS_FILENAMES = {
    "autorun.inf", "recycled.exe", "drive.exe", "svchost.exe", "usb.exe",
    "system.exe", "recycler", "$recycle.bin", "desktop.ini.exe", "folder.exe"
}

# Regex / String signature rules for shellcode, obfuscation, malware commands
SIGNATURE_PATTERNS = [
    {
        "id": "PS_HIDDEN",
        "name": "Hidden PowerShell Execution",
        "pattern": r"(?i)powershell.*(?:-w\s+hidden|-windowstyle\s+hidden|-enc|-encodedcommand)",
        "severity": "MALICIOUS",
        "score": 40
    },
    {
        "id": "CMD_SILENT",
        "name": "Silent Command Prompt Payload",
        "pattern": r"(?i)cmd\.exe\s+/(?:c|k)\s+start\s+/b",
        "severity": "SUSPICIOUS",
        "score": 30
    },
    {
        "id": "WSCRIPT_SHELL",
        "name": "WScript Shell Automation Object",
        "pattern": r"(?i)WScript\.CreateObject\(\"WScript\.Shell\"\)",
        "severity": "SUSPICIOUS",
        "score": 25
    },
    {
        "id": "BASE64_EXEC",
        "name": "Base64 Obfuscated Execution String",
        "pattern": r"(?i)(?:eval|exec)\s*\(\s*base64_decode",
        "severity": "MALICIOUS",
        "score": 35
    },
    {
        "id": "MIMIKATZ_STR",
        "name": "Mimikatz / Credential Harvester Indicator",
        "pattern": r"(?i)(?:mimikatz|sekurlsa|lsadump|logonpasswords)",
        "severity": "CRITICAL",
        "score": 50
    },
    {
        "id": "REVERSE_SHELL",
        "name": "Reverse Shell / Socket Connection",
        "pattern": r"(?i)(?:/bin/sh\s+-i|/bin/bash\s+-i|nc\s+-e|socket\.socket)",
        "severity": "CRITICAL",
        "score": 50
    },
    {
        "id": "AUTORUN_EXEC",
        "name": "Autorun Execution Command",
        # Only match an open=/shellexecute= line whose value actually points at an
        # executable-type file. Previously this matched "open=" or "shellexecute="
        # anywhere in ANY file (e.g. a plain .ini config line like
        # "open=default_handler.dll"), which is common and harmless.
        "pattern": r"(?im)^\s*(?:open|shellexecute)\s*=\s*\S+\.(?:exe|bat|cmd|com|scr|vbs|vbe|ps1|hta|wsf|pif)\b",
        "severity": "MALICIOUS",
        "score": 45
    },
    {
        "id": "LNK_SUSPICIOUS_TARGET",
        "name": "Suspicious Shortcut Target Path",
        # Require word boundaries and the interpreter's real executable name, so this
        # no longer matches the bare substring "cmd" inside ordinary prose (e.g. a
        # README that mentions "the cmd shortcuts") or unrelated words.
        "pattern": r"(?i)\b(?:powershell\.exe|cmd\.exe|cscript\.exe|wscript\.exe|mshta\.exe|certutil\.exe|bitsadmin\.exe)\b",
        "severity": "MALICIOUS",
        "score": 40
    }
]

# Built-in sample database of known malware hashes (MD5 & SHA256)
KNOWN_MALWARE_HASHES = {
    # Sample test signatures / EICAR test file hashes & generic test malware
    "44d88612fea8a8f36de82e1278abb02f": {"name": "EICAR-Test-File (MD5)", "severity": "CRITICAL"},
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": {"name": "EICAR-Test-File (SHA256)", "severity": "CRITICAL"},
    "131f44c4e7303080ff4354fa5d013c72": {"name": "USB.Worm.Stuxnet.Variant (MD5)", "severity": "CRITICAL"},
    "84c6082982d6159670f5e1ad8797f1f28b49525c270d47ac77501a35760811e9": {"name": "USB.Worm.RaspberryRobin.Variant (SHA256)", "severity": "CRITICAL"},
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": {"name": "Empty-File", "severity": "CLEAN"}
}

# BadUSB / Rubber Ducky Anomaly Rules
BADUSB_HEURISTICS = {
    "STORAGE_AND_HID": {
        "description": "Device presents as both Storage and Human Interface Device (HID Keyboard). Potential Rubber Ducky / BadUSB spoofing attack.",
        "risk_add": 50,
        "severity": "CRITICAL"
    },
    "MISSING_DESCRIPTORS": {
        "description": "USB device is missing standard Vendor or Product string descriptors.",
        "risk_add": 25,
        "severity": "SUSPICIOUS"
    },
    "UNEXPECTED_HID": {
        "description": "Unregistered HID keyboard interface connected via external USB mass storage port.",
        "risk_add": 40,
        "severity": "MALICIOUS"
    }
}
