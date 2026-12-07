#!/usr/bin/env bash
# ==============================================================================
# SentinelTwin — Stop All Running Services
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "$SCRIPT_DIR/backend/app.py" ]]; then
    ROOT_DIR="$SCRIPT_DIR"
elif [[ -f "$SCRIPT_DIR/../backend/app.py" ]]; then
    ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
elif [[ -f "$SCRIPT_DIR/../sentineltwin/backend/app.py" ]]; then
    ROOT_DIR="$(cd "$SCRIPT_DIR/../sentineltwin" && pwd)"
elif [[ -f "$SCRIPT_DIR/sentineltwin/backend/app.py" ]]; then
    ROOT_DIR="$(cd "$SCRIPT_DIR/sentineltwin" && pwd)"
else
    ROOT_DIR="$SCRIPT_DIR"
fi
cd "$ROOT_DIR"

echo "======================================================================"
echo "  🛑 SentinelTwin — Stopping Running Services                         "
echo "======================================================================"

stop_port() {
    local port="$1"
    echo "[*] Checking for processes listening on port $port..."
    if command -v lsof >/dev/null 2>&1; then
        local pids
        pids=$(lsof -ti :"$port" -sTCP:LISTEN 2>/dev/null || true)
        for PID in $pids; do
            if [[ -n "$PID" ]] && [[ "$PID" != "0" ]]; then
                echo "[*] Terminating process on port $port (PID: $PID)..."
                kill -TERM "$PID" 2>/dev/null || kill -9 "$PID" 2>/dev/null || true
            fi
        done
    elif command -v netstat >/dev/null 2>&1; then
        local pids
        pids=$(netstat -ano 2>/dev/null | grep -E ":$port[[:space:]].*LISTENING" | awk '{print $NF}' | sort -u || true)
        for PID in $pids; do
            if [[ "$PID" != "0" ]] && [[ -n "$PID" ]]; then
                echo "[*] Terminating process on port $port (PID: $PID)..."
                taskkill //F //PID "$PID" 2>/dev/null || kill -9 "$PID" 2>/dev/null || true
            fi
        done
    fi
}

stop_port 5000
stop_port 5173

# Fallback process killing for POSIX/Linux/macOS
if command -v pkill >/dev/null 2>&1; then
    pkill -f "backend\.app" 2>/dev/null || true
    pkill -f "windows_sensor\.py" 2>/dev/null || true
    pkill -f "vite" 2>/dev/null || true
fi

echo "[+] SentinelTwin services successfully stopped."
