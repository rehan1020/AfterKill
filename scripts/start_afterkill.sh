#!/usr/bin/env bash
# =============================================================================
# start_afterkill.sh — Start AfterKill v2 (sensor + web dashboard + tunnel)
#
# Runs STRICTLY inside the Fedora 44 WSL2 VM (zero Windows host changes).
# Starts:
#   1. Root eBPF sensor daemon (Unix control socket, cgroup-scoped kill switch)
#   2. Unprivileged `afterkill` web dashboard (127.0.0.1:18080, polling UI)
#   3. Optional Cloudflare Quick Tunnel publishing ONLY port 18080
#      (pass --no-tunnel for strictly offline local-only mode)
# =============================================================================
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE_DIR="${AFTERKILL_STATE_DIR:-/var/lib/afterkill}"
RUN_DIR="${AFTERKILL_RUN_DIR:-/run/afterkill}"
LOG_DIR="/var/log/afterkill"
PORT="${AFTERKILL_DASHBOARD_PORT:-18080}"
START_TUNNEL=1

for arg in "$@"; do
  case "$arg" in
    --no-tunnel) START_TUNNEL=0 ;;
    *) echo "Unknown flag: $arg" >&2; exit 2 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "Run as root inside Fedora WSL2: sudo bash scripts/start_afterkill.sh [--no-tunnel]" >&2
  exit 1
fi

# Stop any prior instance cleanly first
bash "${REPO_DIR}/scripts/stop_afterkill.sh" >/dev/null 2>&1 || true

# Ensure kheaders is loaded for BCC compilation
modprobe kheaders 2>/dev/null || true

# Ensure unprivileged `afterkill` service user exists
if ! id -u afterkill >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /sbin/nologin afterkill
fi

mkdir -p "$STATE_DIR" "$RUN_DIR" "$LOG_DIR"
chown root:afterkill "$STATE_DIR" "$RUN_DIR" "$LOG_DIR"
chmod 2775 "$STATE_DIR"
chmod 0770 "$RUN_DIR"
chmod 0770 "$LOG_DIR"

# Generate or reuse access code stored root/afterkill-readable only
CODE_FILE="${STATE_DIR}/access_code"
if [[ -n "${AFTERKILL_ACCESS_CODE:-}" ]]; then
  printf '%s' "$AFTERKILL_ACCESS_CODE" > "$CODE_FILE"
elif [[ ! -s "$CODE_FILE" ]]; then
  python3 -c 'import secrets; print(secrets.token_urlsafe(12), end="")' > "$CODE_FILE"
fi
chown root:afterkill "$CODE_FILE"
chmod 0640 "$CODE_FILE"
ACCESS_CODE="$(cat "$CODE_FILE")"

export PYTHONPATH="$REPO_DIR"
export AFTERKILL_STATE_DIR="$STATE_DIR"
export AFTERKILL_RUN_DIR="$RUN_DIR"
export AFTERKILL_DB_PATH="${STATE_DIR}/afterkill.db"
export AFTERKILL_CONTROL_SOCK="${RUN_DIR}/control.sock"
export AFTERKILL_DASHBOARD_HOST="127.0.0.1"
export AFTERKILL_DASHBOARD_PORT="$PORT"

# 1. Start root eBPF sensor daemon
nohup python3 -m afterkill.sensor_daemon > "${LOG_DIR}/sensor.log" 2>&1 &
echo $! > "${RUN_DIR}/sensor.pid"

# Wait for control socket (max 20s while BCC compiles probe)
for _ in $(seq 1 40); do
  if [[ -S "${RUN_DIR}/control.sock" ]]; then
    break
  fi
  if ! kill -0 "$(cat "${RUN_DIR}/sensor.pid")" 2>/dev/null; then
    echo "ERROR: sensor_daemon exited early. Check ${LOG_DIR}/sensor.log:" >&2
    tail -n 30 "${LOG_DIR}/sensor.log" >&2 || true
    exit 1
  fi
  sleep 0.5
done

if [[ ! -S "${RUN_DIR}/control.sock" ]]; then
  echo "ERROR: sensor control socket did not appear in time." >&2
  tail -n 30 "${LOG_DIR}/sensor.log" >&2 || true
  exit 1
fi

# 2. Start unprivileged web dashboard as `afterkill` user
: > "${LOG_DIR}/web.log"
chown afterkill:afterkill "${LOG_DIR}/web.log"
su -s /bin/bash afterkill -c "
  export PYTHONPATH='$REPO_DIR'
  export AFTERKILL_STATE_DIR='$STATE_DIR'
  export AFTERKILL_RUN_DIR='$RUN_DIR'
  export AFTERKILL_DB_PATH='${STATE_DIR}/afterkill.db'
  export AFTERKILL_CONTROL_SOCK='${RUN_DIR}/control.sock'
  export AFTERKILL_ACCESS_CODE_FILE='$CODE_FILE'
  export AFTERKILL_DASHBOARD_HOST='127.0.0.1'
  export AFTERKILL_DASHBOARD_PORT='$PORT'
  nohup python3 -m afterkill.web > '${LOG_DIR}/web.log' 2>&1 &
  echo \$! > '${RUN_DIR}/web.pid'
"

for _ in $(seq 1 20); do
  if curl -sf "http://127.0.0.1:${PORT}/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.25
done

if ! curl -sf "http://127.0.0.1:${PORT}/health" >/dev/null 2>&1; then
  echo "ERROR: web dashboard did not become healthy. Check ${LOG_DIR}/web.log:" >&2
  tail -n 30 "${LOG_DIR}/web.log" >&2 || true
  exit 1
fi

echo "================================================================"
echo " AfterKill v2 started (sensor=root, dashboard=afterkill)"
echo " Local URL   : http://127.0.0.1:${PORT}"
echo " Access Code : ${ACCESS_CODE}"
echo "================================================================"

# 3. Optional Cloudflare Quick Tunnel (dashboard port ONLY)
if [[ "$START_TUNNEL" -eq 1 ]]; then
  CF_BIN="${AFTERKILL_CLOUDFLARED:-$(command -v cloudflared || echo /usr/local/bin/cloudflared)}"
  if [[ -x "$CF_BIN" ]]; then
    : > "${LOG_DIR}/tunnel.log"
    nohup "$CF_BIN" tunnel --no-autoupdate --url "http://127.0.0.1:${PORT}" > "${LOG_DIR}/tunnel.log" 2>&1 &
    echo $! > "${RUN_DIR}/tunnel.pid"
    TUNNEL_URL=""
    for _ in $(seq 1 40); do
      TUNNEL_URL="$(grep -Eo 'https://[a-z0-9-]+\.trycloudflare\.com' "${LOG_DIR}/tunnel.log" | head -n 1 || true)"
      if [[ -n "$TUNNEL_URL" ]]; then
        break
      fi
      sleep 0.5
    done
    if [[ -n "$TUNNEL_URL" ]]; then
      echo "$TUNNEL_URL" > "${RUN_DIR}/tunnel.url"
      echo " Public URL  : ${TUNNEL_URL}"
    else
      echo " WARN: Tunnel started; URL not parsed yet. Check ${LOG_DIR}/tunnel.log"
    fi
  else
    echo " WARN: cloudflared not found at ${CF_BIN}; running local-only."
    echo "       Install Linux cloudflared into /usr/local/bin/cloudflared to enable the Quick Tunnel."
  fi
fi
echo " Stop all    : sudo bash scripts/stop_afterkill.sh"
echo "================================================================"
