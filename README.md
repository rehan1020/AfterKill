# AfterKill v2

**PS #1 — Dark-Web Leak & Exposed-Credential Early Warning System**

*Killing the process doesn’t un-steal the key.*

**Live 24/7 Replay Demo:** https://afterkill.rehan01shashi.workers.dev *(real Fedora 44 eBPF snapshot + 4-source synthetic offline threat-intel feeds)*

`AfterKill v2` correlates **scattered dark-web/leak threat-intel feeds** with **real Linux eBPF host telemetry** to catch exposed credentials and leaked tokens early, eliminate alert fatigue via cross-source deduplication and deterministic severity scoring, rotate compromised secrets automatically, and **prove with HTTP `401` that old secrets and sessions are dead**.

> **Platform:** Linux (tested on Fedora 44 WSL2, kernel `6.6.87.2-microsoft-standard-WSL2`) · **Runtime:** Python 3.10+, BCC, SQLite (WAL), Podman · **Mode:** Offline-first, sandboxed demo with fake secrets only

---

## PS #1 Problem Statement Mapping

| PS #1 Requirement | How AfterKill v2 Solves It |
| :--- | :--- |
| **Exposed credentials & leaked tokens** | SHA-256 fingerprint-only secret inventory (`afterkill/inventory.py`) tracking `.env` API tokens, SSH keys, and service secrets with **zero plaintext values stored**. |
| **Scattered threat-intel sources** | Offline multi-source breach bundle importer (`afterkill/feed.py`) ingesting synthetic dark-web combo dumps, paste-site mirrors, stealer-log archives, and public-repo leaks. |
| **Alert fatigue & slow manual triage** | **Cross-source deduplication** (`dedup_key = breach:fp:<sha256>`) collapses repeated sightings across feeds into one unique incident ranked by `verdict × privilege`. Unmatched noise is filtered out automatically. |
| **Early warning before account takeover** | `PRE_LEAK_WARNING` catches exfiltration *before* a token appears on dark-web feeds; `CONFIRMED_PATH` links a leak match to the exact multi-process host tree; `UNKNOWN_ORIGIN` rotates feed-only leaks and flags investigation; `WATCH` requests human approval. |
| **Prevent unauthorized access** | Loopback `mock_auth` rotates secrets & revokes active sessions automatically (`afterkill/contain.py`); closure gate (`afterkill/receipt.py`) refuses `CLOSED` until **both** old secret and old session return **HTTP `401`**. |

> **Transparency:** Host syscall telemetry, multi-process tree tracing, cgroup-scoped SIGKILL, and internal sink SHA-256 receipts come from **real eBPF + Podman executions**. Dark-web/leak bundles use **synthetic offline JSON feeds** (no live scraping or external APIs).

---

## Why AfterKill?

Killing an exfiltration process stops future damage — it does **not** invalidate any `.env` token or SSH key the process already read and sent out. AfterKill closes the post-kill loop end-to-end:

1. **Trace** the full multi-process fork/exec tree past a 2-second window — capturing `open`, `openat`, `openat2` (with return codes) and `connect`/`sendto` IPv4/IPv6 destinations.
2. **Inventory** secrets strictly by **path and SHA-256 fingerprint** (never plaintext values).
3. **Correlate** host tree evidence against an offline synthetic breach feed (with idempotent deduplication).
4. **Decide** using a deterministic four-verdict matrix — **an ML anomaly score alone never triggers rotation**.
5. **Contain** by rotating compromised secrets and revoking active sessions via a local loopback mock auth service.
6. **Prove & Close** with an incident receipt whose closure gate blocks `CLOSED` until **both** the old secret and the old session return HTTP `401`/`403`.

---

## Architecture

```mermaid
flowchart LR
  subgraph Sandbox["Disposable Podman Sandbox (--internal, no internet)"]
    ATK["Attack Tree (sh -> cat -> nc)"]
    FS["Fake .env + Fake id_ed25519 (ro)"]
    SINK["Local Sink (SHA-256 only)"]
    ATK --> FS
    ATK --> SINK
  end

  subgraph Root["Root Sensor Daemon (sensor_daemon.py)"]
    BPF["eBPF Probes (ebpf/probes.py)"]
    KILL["Cgroup-Scoped Kill Switch"]
    TRACE["ProcessTreeTracer + SQLite WAL"]
    CORR["Feed + Verdict Engine"]
    AUTH["Loopback Mock Auth (SHA-256)"]
    BPF --> TRACE --> CORR --> AUTH
    BPF --> KILL
  end

  subgraph Web["Unprivileged Web Tier (user: afterkill)"]
    UI["Polling SOC Console (web.py, 127.0.0.1:18080)"]
  end

  ATK -. syscalls & cgroup_id .-> BPF
  KILL -. SIGKILL (cgroup-locked) .-> ATK
  UI -- "fixed JSON via Unix socket" --> Root
  TRACE -. "read-only WAL" .-> UI
  CF["Optional Cloudflare Quick Tunnel"] --> UI
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for BPF maps, WSL2 nested PID namespace resolution, SQLite schema, IPC commands, and container isolation flags.

---

## Quick Start (Fedora 44 on WSL2)

Everything runs inside the **Fedora 44 WSL2 VM**; the Windows host OS is not modified.

### 1. Install dependencies (one-time inside Fedora 44)
```bash
# Ensure kernel headers module is loaded and persisted across WSL restarts
sudo modprobe kheaders
echo kheaders | sudo tee /etc/modules-load.d/kheaders.conf

# Core runtime, Podman (daemonless), BCC, SQLite, and Python RPMs
sudo dnf5 install -y --setopt=install_weak_deps=False \
  podman crun passt conmon \
  bcc bcc-tools python3-bcc \
  tar xz gawk procps-ng iproute util-linux findutils which diffutils \
  sqlite openssl shadow-utils kmod \
  python3-pip python3-numpy python3-scikit-learn python3-joblib python3-psutil python3-rich python3-pytest \
  nmap-ncat curl

# Pre-pull the small offline sandbox base image (8.76 MB)
sudo podman pull docker.io/library/alpine:latest
```

### 2. Optional: install `cloudflared` (only for public Quick Tunnel URLs)
No Cloudflare account is required for Quick Tunnels (`*.trycloudflare.com`).
```bash
sudo curl -fsSL -o /usr/local/bin/cloudflared \
  https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64
sudo chmod 0755 /usr/local/bin/cloudflared
```

### 3. Start & stop the live demo
```bash
cd /mnt/c/Users/<you>/Downloads/afterkill

# Start everything: root sensor + unprivileged web dashboard + Quick Tunnel
sudo bash scripts/start_afterkill.sh

# Or run strictly offline / local-only (no tunnel)
sudo bash scripts/start_afterkill.sh --no-tunnel

# Optional custom access code (otherwise auto-generated and saved in /var/lib/afterkill/access_code)
sudo AFTERKILL_ACCESS_CODE="my-demo-code-2026" bash scripts/start_afterkill.sh

# Stop everything cleanly (kills tunnel first, removing public access immediately)
sudo bash scripts/stop_afterkill.sh
```

`start_afterkill.sh` prints the **Local URL** (`http://127.0.0.1:18080`), the **Public URL** (when tunnel is enabled), and the **Access Code**.

---

## Using the Live Demo Console

1. Open the Local URL (or Public URL on a phone over mobile data) and enter the **Access Code**.
2. Click **Launch Attack Demo** once. Rapid double-clicks are blocked (`HTTP 429` cooldown / `409` single-run mutex).
3. Watch real eBPF telemetry poll every `750ms` (no SSE or WebSockets):
   - **KPI Strip**: demo runs, events traced, killed PIDs, rotated secrets, HTTP `401` proofs passed, and sink SHA-256 receipts.
   - **Live 6-Stage Pipeline**: `01 detected` → `02 killed` → `03 traced` → `04 rotated` → `05 verified` → `06 closed` with exact `+elapsed` timings.
   - **Live Kernel Event Feed**: real `fork`, `exec`, `openat`, and `connect` rows with secret-read and outbound-connection highlighting plus return codes (`fd=...` / `err=...`).
   - **Attributed Process Tree**: unified multi-process tree linking `cat` (reading `/sandbox/secrets/.env` and `/sandbox/secrets/id_ed25519`) and `nc` (connecting to the internal sink ~2.3 seconds later) into one attack tree.
   - **Audit Timeline & Recent Runs**: real `audit_log` transitions and run duration history.
4. Click any incident ID to open its **Incident Receipt** (`/incident/<id>`):
   - Verdict, severity score bar, rules matched vs ML score
   - Secret metadata (path, owner, service, privilege, rotation method, SHA-256 fingerprints — **never plaintext**)
   - Attributed process tree & containment action log
   - **Rejection Proof Gate**: `old_secret_rejected` → `HTTP 401`, `old_session_rejected` → `HTTP 401`, and closure-gate notice.

> Every run executes inside a fresh disposable Podman container with an honest **`DEMO SANDBOX`** badge, fake generated secrets, zero internet access inside the container, and automatic teardown afterwards.

---

## Verdicts & Policy Matrix

| Breach feed | Host evidence (same tree) | Verdict | Action |
| :--- | :--- | :--- | :--- |
| Match | Secret read + outbound connect | `CONFIRMED_PATH` | Rotate and end sessions automatically |
| No match | Secret read + outbound connect | `PRE_LEAK_WARNING` | Rotate automatically **only if a detection rule matched** |
| Match | No observed read | `UNKNOWN_ORIGIN` | Rotate, then flag for investigation |
| No match | Read only | `WATCH` | Ask for human approval |

- Severity (`low`, `medium`, `high`, `critical`, scored `0–100`) combines **verdict × secret privilege**.
- **Hard invariant:** An ML anomaly score alone (`ml_only=True` without a deterministic rule match) **never** triggers automatic rotation.
- Each live demo run places the fake `.env` fingerprint in the synthetic breach bundle and leaves the fake SSH key unmatched so one run demonstrates both **`CONFIRMED_PATH`** (`critical 100`) and **`PRE_LEAK_WARNING`** (`high 82`). All four verdicts are covered by automated tests.

---

## What Is New vs `eBPF-Shield` (v1)

| Area | v1 (`eBPF-Shield`) | AfterKill v2 |
| :--- | :--- | :--- |
| File & network telemetry | `openat` only (no `dirfd`/flags/`ret`); `connect` left empty; `write` copied raw user buffers | `open`, `openat`, `openat2` (with `dirfd`, `flags`, `ret` — catches Alpine/musl `SYS_open`), `connect`/`sendto` IPv4/IPv6 IP+port, `sched_process_fork`/`sched_process_exec`; zero `write` buffer capture |
| Process correlation | 2-second per-PID window; `ppid` unused downstream | SQLite long-horizon history + unified fork/exec process trees |
| WSL2 PID namespaces | Racy global `my_pid_map`; unsafe `os.kill(pid, 0)` fallback | Race-free `bpf_get_ns_current_pid_tgid` emitting both `local_pid` and `global_pid` |
| Kill switch scope | Global PID blacklist, `comm` whitelist | Double-gated cgroup v2 kill switch (eBPF `kill_cgroups` + user-space `/proc/<pid>/cgroup`) locked to active sandbox container |
| `ptrace` hook | Tracepoint + unconditional x86_64 kprobe (double-counted) | Single `sys_enter_ptrace` tracepoint |
| Post-kill workflow | Forensic log only (live `syscall_chain` omitted) | Fingerprint inventory, breach feed + dedup, 4-verdict engine, loopback mock auth rotation/revocation, HTTP `401` proofs, closure-gated receipts |
| Demo interface | Terminal Rich TUI only | Disposable offline Podman sandbox + non-root polling SOC web console + Quick Tunnel scripts |

---

## Security & Privacy Guarantees

- **Offline by default**: Zero external APIs, fonts, CDNs, or telemetry at runtime. (The Cloudflare Quick Tunnel is only started when publishing the dashboard port.)
- **Zero plaintext secret storage**: SQLite, inventory, mock auth, sink logs, and forensic logs store SHA-256 fingerprints and paths only. Ephemeral secrets exist only inside a disposable run directory (deleted in `finally:`) and volatile memory for proof checks.
- **Fake secrets only**: Each run generates a fresh `ak_fake_*` token and disposable `ed25519` keypair via `ssh-keygen`.
- **Privilege separation**: Root eBPF sensor daemon listens on `/run/afterkill/control.sock` (`0660`, `root:afterkill`) accepting only fixed JSON commands (`get_status`, `start_demo_run`, `approve_incident`). The web server runs as unprivileged user `afterkill`.
- **Restricted UI attack surface**: One button only — no shell, no uploads, no free-text inputs (login password field only), polling only (no SSE/WebSockets), constant-time access-code comparison, CSRF tokens, strict CSP (`default-src 'self'`), and sliding-window rate limiting.
- **Sandbox isolation**: Rootful Podman container with `--network=afterkill-net` (`--internal`, zero internet), `--read-only`, `--tmpfs /tmp:rw,noexec,nosuid,size=16m`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--memory=128m`, `--pids-limit=64`.

See [SECURITY.md](SECURITY.md) for the full threat model and safety invariants.

---

## Verification & Test Results

Run inside Fedora 44 WSL2:
```bash
python3 -m pytest -v
```

Latest verified results on Fedora 44 WSL2 (`6.6.87.2-microsoft-standard-WSL2`, BCC `0.35.0`, Podman `5.8.11`, SQLite `3.51.2`):
- **Automated suite**: `80 passed, 0 failed` (`9.86s`) — covers legacy v1 behavior (including `/proc/self/maps` fix), Phases 1–6 (including cross-source breach-feed deduplication), `ml_only` rotation block, cgroup kill-switch refusal, and web auth/CSRF/rate-limit/no-SSE/no-CDN checks.
- **Live eBPF probe verification**: exact `local_pid`/`global_pid` mapping, `openat` hit+miss (`ret >= 0` / `< 0`), `connect` IP:port, `sched_process_exec`, zero `write()` canary leakage, single `ptrace` event, `lost_v1=0`, `lost_v2=0`.
- **Kill-switch negative tests**: verified refusal against live `sensor`, `web`, and `shell` PIDs (all remained alive).
- **End-to-end live demo runs**: `10/10` consecutive acceptance runs passed (`6.9s–7.2s` each) and `15/15` total recorded runs (`405` traced events, `60/60` HTTP `401` rejection proofs, `15` hash-only sink receipts, `0` leftover containers/run dirs, `0` plaintext secret matches in logs/DB).
- **Cross-source PS #1 feed replay**: `4` scattered synthetic feeds → `19` raw sightings → `14` unmatched noise filtered → `3` duplicates collapsed → `2` unique leaked credentials (**`89.5%` noise reduction**), producing all 4 verdicts (`CONFIRMED_PATH`, `PRE_LEAK_WARNING`, `UNKNOWN_ORIGIN`, `WATCH`).
- **Tunnel lifecycle**: verified `GET /login` → `200` and `GET /api/state` → `401` over HTTPS, dropping to `530` immediately after `scripts/stop_afterkill.sh`. *(Manual check on a physical phone over mobile data is recommended before live presentation.)*

---

## Repository Layout

```text
afterkill/
  db.py              # SQLite WAL schema & plaintext leak scanner
  tracer.py          # Phase 1: multi-process fork/exec tree tracker
  inventory.py       # Phase 2: SHA-256 fingerprint-only secret inventory
  feed.py            # Phase 3: offline breach bundle importer + dedup
  verdict.py         # Phase 4: 4-verdict correlation & ML-only guard
  mock_auth.py       # Phase 5: loopback hashed-only mock auth server
  contain.py         # Phase 5: rotation, revocation & 401 proof runner
  receipt.py         # Phase 6: incident receipt & closure gate
  sandbox.py         # Disposable offline Podman sandbox & hash-only sink
  sensor_daemon.py   # Root eBPF sensor daemon & Unix control socket
  web.py             # Unprivileged polling SOC dashboard (no CDN/SSE)
core/                # Legacy v1 consumer, feature extractor, detector, killer
ebpf/                # Upgraded kernel probes (v1 + v2 TraceEvent) & syscall map
dashboard/           # Legacy v1 Rich TUI dashboard
scripts/
  start_afterkill.sh # One-command startup (sensor + web + optional tunnel)
  stop_afterkill.sh  # One-command shutdown (tunnel first, then stack & cleanup)
  export_replay.py   # Exports real DB run + 4-source PS #1 scenario to site/data/
site/                # Live 24/7 Cloudflare Workers demo console (no CDN, zero secrets)
tests/               # Unit, integration, sandbox & dashboard security tests
docs/
  USAGE_GUIDE.md     # Step-by-step setup, demo & troubleshooting guide
  ARCHITECTURE.md    # Technical deep dive for AfterKill v2
  DEMO_VIDEO_CHECKLIST.md
main.py              # Legacy v1 CLI (train / detect / --dry-run)
config.py            # Centralized v1 + v2 configuration
```

---

## Legacy v1 CLI

The original `eBPF-Shield` CLI remains intact inside Linux/WSL2:
```bash
sudo python3 main.py train --duration 60
sudo python3 main.py detect --dry-run
sudo python3 main.py detect
```
> Do **not** run legacy `demo/benign_workload.sh` in offline environments (it calls `httpbin.org`, `example.com`, and `ifconfig.me`), and never run `demo/attack_privesc.sh` or `demo/attack_file_exfil.sh` outside a disposable sandbox.

---

## Known Limits

- **Kernel headers required**: Needs Linux with `CONFIG_BPF_SYSCALL`, `CONFIG_TRACEPOINTS`, `CONFIG_CGROUP_BPF`, and matching headers (`kheaders` or `kernel-devel`).
- **Mock rotation backend**: Rotation and rejection proofs run against the local loopback `mock_auth` service and synthetic breach bundles rather than a production IAM/secret manager.
- **Path resolution**: `open`/`openat`/`openat2` capture up to 255 bytes of `filename`; relative paths opened via a non-`AT_FDCWD` `dirfd` record the relative path and numeric `dirfd`.
- **Single-run, in-memory sessions**: One demo run executes at a time; web login sessions clear if `web.py` restarts.
- **Ephemeral Quick Tunnel URLs**: Each start produces a new `*.trycloudflare.com` hostname.
- **v1 `mprotect`/`mmap` heuristics**: Flag-string checks in `core/feature_extractor.py` only fire on synthetic unit-test events because the v1 eBPF hooks emit empty `arg` for those syscalls.

---

## Documentation

- [docs/USAGE_GUIDE.md](docs/USAGE_GUIDE.md) — Full step-by-step usage, demo walkthrough, verification & troubleshooting guide
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Internal design, BPF maps, SQLite schema, IPC & isolation details
- [docs/DEMO_VIDEO_CHECKLIST.md](docs/DEMO_VIDEO_CHECKLIST.md) — Backup demo recording shot list
- [site/](site/) — Hosted 24/7 interactive demo console deployed on Cloudflare Workers at https://afterkill.rehan01shashi.workers.dev (ambient `SIM` monitoring + feed scan cycle overlaid with real exported Fedora 44 `EBPF` attack replay & HTTP `401` proofs)
- [SECURITY.md](SECURITY.md) — Threat model & safety invariants
- [CONTRIBUTING.md](CONTRIBUTING.md) — Local development & contributor rules
- [LICENSE](LICENSE) — MIT License
