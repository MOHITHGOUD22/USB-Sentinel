#!/bin/bash
# USB-Sentinel Guard One-Click Launcher

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
cd "$SCRIPT_DIR"

if [ ! -d ".venv" ]; then
    echo "Creating Python Virtual Environment..."
    python3 -m venv .venv
    .venv/bin/pip install -r requirements.txt
fi

echo "========================================================="
echo "  🛡️ USB-SENTINEL GUARD | USB MALWARE DETECTION SYSTEM  "
echo "========================================================="
echo "Starting backend server on http://localhost:8000 ..."
echo "Opening web dashboard in your browser..."

.venv/bin/python -m uvicorn backend.app:app --host 0.0.0.0 --port 8000 --reload
