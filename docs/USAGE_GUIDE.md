# AfterKill v2 — Usage Guide

**PS #1 — Dark-Web Leak & Exposed-Credential Early Warning System**

**Live 24/7 Hosted Demo:** https://afterkill.rehan01shashi.workers.dev *(continuous simulated ambient monitoring + feed scanner, overlaid with a real Fedora 44 eBPF attack capture & HTTP `401` proofs)*

Step-by-step instructions to install, run, demo, export snapshots, inspect, troubleshoot, and shut down **AfterKill v2**.

> All commands below run inside a Linux host or the **Fedora 44 WSL2 VM**. Your Windows host OS is not modified.

---

## 1. Prerequisites

| Requirement | Notes |
| :--- | :--- |
| OS | Linux (tested on **Fedora 44** inside **WSL2**, kernel `6.6.87.2-microsoft-standard-WSL2`) |
| Kernel features | `CONFIG_BPF_SYSCALL`, `CONFIG_TRACEPOINTS`, `CONFIG_CGROUP_BPF`, `CONFIG_PID_NS`, `CONFIG_USER_NS`, `CONFIG_OVERLAY_FS` |
| Kernel headers | `kheaders` module (`/sys/kernel/kheaders.tar.xz`) on WSL2, or matching `kernel-devel` on bare-metal Fedora |
| Container runtime | **Podman** (daemonless, cgroup v2, `crun`, `netavark`) |
| Privileges | `root` (via `sudo`) for the eBPF sensor daemon; the web dashboard runs automatically as non-root user `afterkill` |
| Optional | Linux `cloudflared` binary only if you want a public `*.trycloudflare.com` URL (no Cloudflare account required) |

---

## 2. One-Time Setup (Fedora 44 on WSL2)

If Fedora 44 is not yet installed in WSL2 (from Windows PowerShell):
```powershell
wsl --install -d FedoraLinux-44 --no-launch
```

Open Fedora 44 and clone the repository (or `cd` into your existing copy):
```bash
# Example clone
git clone https://github.com/rehan1020/AfterKill.git
cd AfterKill
```

Install system packages, BCC, Podman, SQLite, and Python dependencies:
```bash
# Load and persist WSL2 kernel headers matching the running kernel
sudo modprobe kheaders
echo kheaders | sudo tee /etc/modules-load.d/kheaders.conf

# Install runtime dependencies
sudo dnf5 install -y --setopt=install_weak_deps=False \
  podman crun passt conmon \
  bcc bcc-tools python3-bcc \
  tar xz gawk procps-ng iproute util-linux findutils which diffutils \
  sqlite openssl shadow-utils kmod \
  python3-pip python3-numpy python3-scikit-learn python3-joblib python3-psutil python3-rich python3-pytest \
  nmap-ncat curl

# Pre-pull the small offline base image (8.76 MB) for sandbox containers
sudo podman pull docker.io/library/alpine:latest
```

*(Optional)* Install Linux `cloudflared` inside Fedora 44 if you want a public HTTPS Quick Tunnel URL:
```bash
sudo curl -fsSL -o /usr/local/bin/cloudflared \
  https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64
sudo chmod 0755 /usr/local/bin/cloudflared
```

---

## 3. Starting AfterKill v2

Always run from the repository root folder (on WSL2 Windows mounts, e.g. `cd /mnt/c/Users/<you>/Downloads/afterkill`).

### Mode A — Local + Public Cloudflare Quick Tunnel (default)
```bash
sudo bash scripts/start_afterkill.sh
```
No Cloudflare account is required. You will see output similar to:
```text
================================================================
 AfterKill v2 started (sensor=root, dashboard=afterkill)
 Local URL   : http://127.0.0.1:18080
 Access Code : <generated-code>
 Public URL  : https://<random-words>.trycloudflare.com
 Stop all    : sudo bash scripts/stop_afterkill.sh
================================================================
```

### Mode B — Strictly Offline / Local-Only (no tunnel)
```bash
sudo bash scripts/start_afterkill.sh --no-tunnel
```

### Mode C — Custom Access Code
```bash
sudo AFTERKILL_ACCESS_CODE="your-chosen-code" bash scripts/start_afterkill.sh
```
If omitted, a random access code is generated and saved at `/var/lib/afterkill/access_code` (mode `0640`, `root:afterkill`).

### Environment Overrides (optional)
| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `AFTERKILL_ACCESS_CODE` | Auto-generated | Sets the dashboard login code |
| `AFTERKILL_DASHBOARD_PORT` | `18080` | Localhost port for the web dashboard |
| `AFTERKILL_STATE_DIR` | `/var/lib/afterkill` | SQLite DB, forensic log, and ephemeral run dir root |
| `AFTERKILL_RUN_DIR` | `/run/afterkill` | PID files, tunnel URL, and Unix control socket |
| `AFTERKILL_SANDBOX_NET` | `afterkill-net` | Name of the `--internal` Podman network |
| `AFTERKILL_SANDBOX_IMAGE` | `docker.io/library/alpine:latest` | Base image for disposable containers |
| `AFTERKILL_CLOUDFLARED` | `$(command -v cloudflared)` | Path to Linux `cloudflared` binary |

---

## 4. Running a Live Demo (Browser & Phone)

1. Open the **Local URL** (`http://127.0.0.1:18080`) on your machine, or open the **Public URL** (`https://<words>.trycloudflare.com`) on a phone over mobile data.
2. Enter the **Access Code** and click **Unlock Console**.
3. Click **Launch Attack Demo** once.
   - Wait ~7 seconds while the console polls live every `750ms`.
   - Clicking rapidly again is intentionally blocked (`HTTP 429` cooldown / `409` single-run mutex).
4. Watch the **6-Stage Containment Pipeline** complete in order:
   1. **`detected`** — eBPF observes both fake secret reads (`.env` + `id_ed25519`) and outbound `connect` to the internal sink.
   2. **`killed`** — Cgroup-scoped kill switch terminates the active attacker tree (never touches dashboard, sensor, or host shell).
   3. **`traced`** — Unified multi-process fork/exec tree is assembled from SQLite across a >2-second window.
   4. **`rotated`** — Local loopback `mock_auth` rotates secrets and revokes active sessions.
   5. **`verified`** — Both the old secret and the old session token are tested and return **HTTP `401`**.
   6. **`closed`** — Closure gate passes, DB plaintext-leak scan confirms zero stored secret values, and the sandbox container + ephemeral directory are destroyed.
5. Read the live SOC panels:
   - **KPI Strip**: total runs, events traced, killed PIDs, rotated secrets, rejection proofs passed, and SHA-256-only sink receipts.
   - **Live Kernel Event Feed**: real `fork`, `exec`, `openat`, and `connect` events from SQLite with secret-read (red) and network-exfil (amber) highlighting.
   - **Attributed Process Tree**: single tree linking `cat` (reading secrets) and `nc` (exfiltrating to the internal sink ~2.3s later).
   - **Secret Inventory**: paths, services, privilege, version, and **SHA-256 fingerprints only**.
   - **Incidents Table**: `.env` receives **`CONFIRMED PATH`** (`critical 100`, matched synthetic breach feed + read + connect); `id_ed25519` receives **`PRE LEAK WARNING`** (`high 82`, rule matched + read + connect).
6. Click either **Incident ID** to open its **Receipt Page** (`/incident/<id>`):
   - Verdict, severity score bar, rule match vs ML score, and recommended action.
   - **Rejection Proof Gate**: proof cards showing `HTTP 401 REJECTED (PROVEN DEAD)` for both `old_secret_rejected` and `old_session_rejected`.
   - Secret metadata (exposed SHA-256 vs current rotated SHA-256), attributed process tree, and containment action log.
7. Click **Lock** in the top bar when done to invalidate your browser session.

---

## 5. Stopping Everything & Removing Public Access

```bash
sudo bash scripts/stop_afterkill.sh
```
This script:
1. Stops `cloudflared` **first**, immediately revoking the public `*.trycloudflare.com` URL (requests return `530`).
2. Stops the unprivileged web dashboard (`afterkill.web`).
3. Stops the root sensor daemon (`afterkill.sensor_daemon`) and removes `/run/afterkill/control.sock`.
4. Destroys any leftover `afterkill-sbx-*` containers, `afterkill-sink`, and the `afterkill-net` internal network.
5. Deletes any leftover directories under `/var/lib/afterkill/runs/`.

---

## 6. Verification & Monitoring Commands

Run inside Fedora 44:

```bash
# Run the full automated test suite (80 tests)
python3 -m pytest -v

# Regenerate the 24/7 hosted demo replay snapshot from the latest real DB run
python3 scripts/export_replay.py

# Verify privilege separation (root sensor vs non-root web server)
ps -fp "$(cat /run/afterkill/sensor.pid)" "$(cat /run/afterkill/web.pid)" -o user,pid,cmd

# Check active Quick Tunnel URL
cat /run/afterkill/tunnel.url

# Inspect service logs
tail -n 30 /var/log/afterkill/sensor.log
tail -n 30 /var/log/afterkill/web.log
tail -n 30 /var/log/afterkill/tunnel.log

# Inspect internal sink receipts (SHA-256 digests only — no secret bytes)
sudo podman logs afterkill-sink

# Confirm zero leftover disposable sandbox containers after a run
sudo podman ps -aq --filter name=afterkill-sbx-
```

### Reset Demo History (optional, while stopped)
```bash
sudo bash scripts/stop_afterkill.sh
sudo rm -f /var/lib/afterkill/afterkill.db* /var/lib/afterkill/forensic_log.jsonl
```
The SQLite database and schema are recreated automatically on the next start.

---

## 7. Troubleshooting

| Symptom | Cause & Fix |
| :--- | :--- |
| `bash: scripts/start_afterkill.sh: No such file or directory` | You are not in the repo folder. Run `cd /mnt/c/Users/<you>/Downloads/afterkill` (or your clone path) first. |
| `BPF compilation failed` in `/var/log/afterkill/sensor.log` | Kernel headers not loaded. Run `sudo modprobe kheaders` and verify `/sys/kernel/kheaders.tar.xz` exists. |
| `Permission denied` on `/var/log/afterkill/web.log` or `control.sock` | Always start with `sudo bash scripts/start_afterkill.sh` so ownership for the `afterkill` group is applied properly. |
| `Public URL` not printed | Ensure `/usr/local/bin/cloudflared` exists and is executable, and check `tail -n 30 /var/log/afterkill/tunnel.log`. |
| `Rate limited. Retry in Xs.` (`HTTP 429`) | Expected cooldown protection (8s per-IP cooldown, 12 launches per 10 minutes). Wait a few seconds and click again. |
| `A demo run is already in progress.` (`HTTP 409`) | Single-run mutex prevents concurrent sandbox containers. Wait ~7 seconds for the active run to finish. |
| Access code forgotten | Check `sudo cat /var/lib/afterkill/access_code` (or restart with `AFTERKILL_ACCESS_CODE=...`). |
| `SENSOR OFFLINE` pill on dashboard | Check `tail -n 30 /var/log/afterkill/sensor.log`, then restart with `sudo bash scripts/start_afterkill.sh`. |
| Localhost URL unreachable from Windows browser | Confirm the server is running inside WSL2 (`curl -sf http://127.0.0.1:18080/health` in Fedora 44). |

---

## 8. Updating the 24/7 Hosted Demo (`site/`)

The static hosted console at https://afterkill.rehan01shashi.workers.dev deploys from `site/` on `main`:
- On load, it runs a continuous v1-style ambient monitoring stream (honestly tagged **`SIM`**) and cycles across the 4 scattered threat-intel feeds every `3.2s` to demonstrate live noise filtering.
- Clicking **Launch Attack Demo** overlays the real Fedora 44 eBPF attack capture (tagged **`EBPF`**) directly onto the running stream with inline red/emerald markers, builds the process tree live, flips all 6 stages (`detected` → `closed`), rotates secrets (`v1 → v2`), proves `HTTP 401` (`6/6`), and showcases all 4 verdicts (`CONFIRMED_PATH`, `PRE_LEAK_WARNING`, `UNKNOWN_ORIGIN`, `WATCH`).
- To refresh `site/data/replay.json` after a new live run in Fedora 44:
  ```bash
  python3 scripts/export_replay.py
  git add site/data/replay.json && git commit -m "Refresh replay snapshot" && git push
  ```

---

## 9. Recording a Backup Demo Video

See [DEMO_VIDEO_CHECKLIST.md](DEMO_VIDEO_CHECKLIST.md) for a ready-to-use 2–3 minute shot list.

---

## 10. Legacy v1 CLI (`eBPF-Shield`)

The original v1 CLI remains available for reference inside Linux/WSL2:
```bash
sudo python3 main.py train --duration 60
sudo python3 main.py detect --dry-run
sudo python3 main.py detect
```
Do **not** run legacy `demo/benign_workload.sh` offline (it reaches external test URLs), and never run `demo/attack_privesc.sh` or `demo/attack_file_exfil.sh` outside a disposable sandbox.
