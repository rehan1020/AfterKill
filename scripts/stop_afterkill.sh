#!/usr/bin/env bash
# =============================================================================
# stop_afterkill.sh — Stop AfterKill v2 tunnel, dashboard, sensor, and sandboxes
# =============================================================================
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

RUN_DIR="${AFTERKILL_RUN_DIR:-/run/afterkill}"
NET_NAME="${AFTERKILL_SANDBOX_NET:-afterkill-net}"

stop_pidfile() {
  local label="$1"
  local pf="$2"
  if [[ -f "$pf" ]]; then
    local pid
    pid="$(cat "$pf" 2>/dev/null || true)"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      for _ in $(seq 1 20); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
      done
      kill -9 "$pid" 2>/dev/null || true
      echo "Stopped ${label} (pid=${pid})"
    fi
    rm -f "$pf"
  fi
}

# 1. Stop tunnel FIRST so public access is removed immediately
stop_pidfile "tunnel" "${RUN_DIR}/tunnel.pid"
rm -f "${RUN_DIR}/tunnel.url"

# 2. Stop unprivileged web dashboard
stop_pidfile "web" "${RUN_DIR}/web.pid"

# 3. Stop root sensor daemon
stop_pidfile "sensor" "${RUN_DIR}/sensor.pid"

# 4. Clean up any stray PID-less processes & socket
rm -f "${RUN_DIR}/control.sock"

# 5. Clean up disposable sandbox containers, sink, and internal network
if command -v podman >/dev/null 2>&1; then
  for cid in $(podman ps -aq --filter "name=afterkill-sbx-" 2>/dev/null || true); do
    podman rm -f -t 1 "$cid" >/dev/null 2>&1 || true
  done
  podman rm -f -t 1 afterkill-sink >/dev/null 2>&1 || true
  podman network rm -f "$NET_NAME" >/dev/null 2>&1 || true
fi

# 6. Wipe any lingering ephemeral run secret dirs
STATE_DIR="${AFTERKILL_STATE_DIR:-/var/lib/afterkill}"
if [[ -d "${STATE_DIR}/runs" ]]; then
  rm -rf "${STATE_DIR}/runs"/*
fi

echo "AfterKill v2 stopped and sandbox cleaned."
