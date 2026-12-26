# AfterKill v2 — Technical Architecture

This document describes the runtime internals of **AfterKill v2**. For the original v1 `eBPF-Shield` notes, see [PROJECT_DEEP_DIVE.md](../PROJECT_DEEP_DIVE.md).

---

## 1. Execution Boundaries

| Component | Privilege | Network | State / Storage |
| :--- | :--- | :--- | :--- |
| `afterkill.sensor_daemon` | `root` (required for eBPF) | Loopback `mock_auth` (`127.0.0.1:18081`) + local Unix socket | Read/write `/var/lib/afterkill/afterkill.db` (SQLite WAL), `/var/lib/afterkill/forensic_log.jsonl`, ephemeral `/var/lib/afterkill/runs/<run_id>` |
| `afterkill.web` | `afterkill` (system user, `nologin`) | `127.0.0.1:18080` only | Read-only SQLite WAL (`mode=ro`), in-memory cookie sessions |
| Disposable attack container | Unprivileged capabilities dropped (`--cap-drop=ALL`) | `afterkill-net` (`--internal`, **no internet**) | Read-only rootfs, `16 MB` `noexec,nosuid` `/tmp` tmpfs, read-only fake secrets mount |
| `afterkill-sink` container | Unprivileged capabilities dropped (`--cap-drop=ALL`) | `afterkill-net` (`--internal`) | Read-only rootfs; logs only `SINK_RX sha256=<digest>` to stderr |
| `cloudflared` *(optional)* | Host/VM process | Outbound Cloudflare edge → `127.0.0.1:18080` | None |

---

## 2. eBPF Probe Design (`ebpf/probes.py`)

### Hooks
- **v2 Process Lifecycle**: `sched_process_fork`, `sched_process_exec` (`data_loc_filename`)
- **v2 File Opens (entry + exit correlated via `openat_inflight` hash)**:
  - `sys_enter_open` / `sys_exit_open` *(catches musl / Alpine BusyBox `SYS_open` #2)*
  - `sys_enter_openat` / `sys_exit_openat`
  - `sys_enter_openat2` / `sys_exit_openat2`
- **v2 Network Destinations**: `sys_enter_connect`, `sys_enter_sendto` — reads `struct sockaddr_in` / `struct sockaddr_in6` via `bpf_probe_read_user` for IPv4/IPv6 IP + port.
- **v1 Backward-Compatible Hooks**: `execve`, `openat`, `open`, `connect`, `ptrace` (single tracepoint, no duplicate kprobe), `setuid`, `clone`, `write` (**never reads `args->buf`**), `mprotect`, `mmap`, `execveat`, `sendto`, `recvfrom`, `read`, `socket`, `unlink`, `rename`.
- **Self-PID Reflection**: `sys_enter_getpid` matched via `bpf_get_ns_current_pid_tgid`.

### Key BPF Maps
| Map | Type | Purpose |
| :--- | :--- | :--- |
| `events` / `trace_events` | `BPF_PERF_OUTPUT` | Separate v1 and v2 perf buffers (`256` pages/CPU each) |
| `blacklist` | `BPF_HASH(u32, u64)` | Maps global `pid` → authorized `cgroup_id` |
| `kill_cgroups` | `BPF_HASH(u64, u32)` | Allowlist of active disposable sandbox container cgroup v2 inode IDs |
| `kill_policy` | `BPF_ARRAY(u32, 1)` | `1` = strict cgroup match required (AfterKill sandbox mode) |
| `trace_filter_mode` / `trace_cgroups` | `BPF_ARRAY` / `BPF_HASH` | Restricts v2 `trace_events` strictly to active sandbox container cgroup(s) |
| `ns_cfg_map` / `my_pid_map` | `BPF_ARRAY` | Distro PID namespace `(dev, ino, local_pid)` → race-free kernel `global_pid` |
| `rate_limit` | `BPF_HASH(rl_key, u64)` | Per-`(pid, syscall_id)` 100 ms rate limit so `read` bursts never drop `sendto` |
| `openat_inflight` | `BPF_HASH(u64, openat_arg)` | Entry-to-exit correlation keyed by `pid_tgid` |

### WSL2 Nested PID Namespace Handling
Inside Fedora 44 WSL2, `/proc/self/status` `NSpid:` exposes only the distro-local PID, hiding the outer WSL2 global PID. `ebpf/probes.py` resolves both:
- `pid` (`global_pid`): used by the kernel `blacklist` map (`bpf_get_current_pid_tgid() >> 32`).
- `local_pid`: computed inside eBPF via `bpf_get_ns_current_pid_tgid(fedora_dev, fedora_ino, &ns, sizeof(ns))`, passed to `ProcessKiller.kill(..., local_pid_override=...)` and double-verified against `/proc/<local_pid>/cgroup` before `os.kill(local_pid, SIGKILL)`.

---

## 3. SQLite Schema (`afterkill/db.py`)

Database location defaults to `/var/lib/afterkill/afterkill.db` (native Linux ext4 for reliable WAL locking, `PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;`):

- `runs` — run lifecycle, stage timestamps JSON (`detected`, `killed`, `traced`, `rotated`, `verified`, `closed`), container/cgroup IDs, summary JSON.
- `processes` — `(run_id, pid)` unique process nodes with `ppid`, `root_pid`, `comm`, `exe`, `cgroup_id`.
- `events` — long-horizon event log (`fork`, `exec`, `openat`, `connect`, `sendto`, `dirfd`, `flags`, `ret`, `dest_ip`, `dest_port`, `timestamp_ns`).
- `secrets` — `path`, `fingerprint`, `file_fingerprint`, `owner`, `service`, `privilege`, `rotation_method`, `active_key_version`, `status`. **No value column exists.**
- `breach_bundles` / `breach_entries` — offline imported JSON bundles (`UNIQUE(bundle_id, fingerprint)`). Cross-source deduplication uses `dedup_key = breach:fp:<sha256>` in `incidents` so the same leaked secret spotted across multiple scattered feeds produces **1** unique incident while preserving every source sighting in `breach_entries` and logging `breach_sighting_deduplicated` in `audit_log`.
- `incidents` — correlated incidents (`dedup_key` UNIQUE), `breach_match`, `host_read`, `host_connect`, `rule_matched`, `ml_only`, `verdict`, `severity`, `severity_score`, `status`.
- `incident_actions` — `rotate_secret`, `revoke_sessions`, or policy-blocked actions (fingerprints/counts only).
- `verification_proofs` — `old_secret_rejected` / `old_session_rejected`, `old_ref_fingerprint`, `http_status`, `rejected`.
- `sink_receipts` — `source_ip`, `byte_count`, `payload_sha256`.
- `audit_log` — run and incident state transition timeline.

---

## 4. Unix Socket IPC Protocol

Socket: `/run/afterkill/control.sock` (`0660`, `root:afterkill`), newline-delimited JSON, `4096` byte read cap:

| Request | Behavior |
| :--- | :--- |
| `{"cmd": "get_status"}` | Returns `busy`, `active_run_id`, `sensor_pid`, `mock_auth_ok`, `sink_ip`, `lost_trace_samples` |
| `{"cmd": "start_demo_run"}` | Acquires single-run mutex and launches predefined sandbox run asynchronously (`409` equivalent if busy) |
| `{"cmd": "approve_incident", "incident_id": "inc-<12 hex>"}` | Approves manual rotation for `WATCH` / `ml_only` incidents |

Any other command or malformed ID is rejected immediately.

---

## 5. Sandbox Container Flags (`afterkill/sandbox.py`)

Each disposable container runs with:
- `--network afterkill-net` (`--internal`, zero internet routing)
- `--read-only` rootfs
- `--tmpfs /tmp:rw,noexec,nosuid,size=16m`
- `--cap-drop=ALL`
- `--security-opt=no-new-privileges`
- `--memory=128m`
- `--pids-limit=64`
- `--stop-timeout=1`
- `-v <ephemeral_secrets_dir>:/sandbox/secrets:ro`

Teardown runs inside a `finally:` block: clears `trace_cgroups`, revokes `cgroup_id` from `kill_cgroups`, clears `blacklist`, removes the container (`podman rm -f -t 1`), wipes ephemeral plaintext secret references in RAM, and deletes `/var/lib/afterkill/runs/<run_id>`.

---

## 6. Live Demo Attack Sequence

1. Generate fresh random `ak_fake_*` token (`.env`) and disposable `ed25519` keypair (`id_ed25519`).
2. Register **SHA-256 fingerprints only** in SQLite `secrets` and loopback `mock_auth`, and issue pre-attack mock sessions held only in memory for proof checks.
3. Boot disposable container and scope probe tracing + kill switch strictly to its cgroup v2 inode.
4. Execute fixed attack chain: `sh` forks `cat /sandbox/secrets/.env /sandbox/secrets/id_ed25519 > /tmp/staged.dat`, sleeps `2.3s` (exceeding v1's 2-second window), forks `nc` sending staged bytes to `afterkill-sink:9000`, and lingers in `exec sleep 30`.
5. Stage **`detected`** once both secret reads and outbound connect to the sink are observed.
6. Stage **`killed`** via cgroup-scoped in-kernel blacklist + `SIGKILL` (negative tests confirm sensor/web/shell are untouched).
7. Stage **`traced`** from SQLite unified process tree.
8. Import synthetic breach bundle containing the fake `.env` fingerprint only (so `.env` → `CONFIRMED_PATH`, `id_ed25519` → `PRE_LEAK_WARNING`).
9. Stage **`rotated`**: rotate both services and revoke active sessions via `mock_auth`.
10. Stage **`verified`**: present old secret and old session token to `mock_auth`, requiring HTTP `401` on every proof.
11. Stage **`closed`**: pass `ReceiptBuilder` closure gate, verify `db.contains_plaintext()` is `False` for all ephemeral values, destroy container, and wipe ephemeral files.

---

## 7. Hosted 24/7 Demo Console (`site/`)

Because static edge hosts cannot load Linux eBPF probes or run Podman sandboxes, `site/` provides a zero-dependency, zero-CDN interactive console deployed at **https://afterkill.rehan01shashi.workers.dev**:
- **`scripts/export_replay.py`** reads the latest completed real run from `/var/lib/afterkill/afterkill.db`, runs a real isolated 4-bundle synthetic PS #1 correlation scenario (using temp SQLite + loopback `MockAuthServer`), verifies zero ephemeral secrets leaked, and writes `site/data/replay.json`.
- **`site/app.js`** streams clearly labeled `SIM` ambient background rows and cycles a live feed scanner across all 4 threat-intel bundles. Clicking **Launch Attack Demo** overlays the real `EBPF` attack events directly onto the running stream (no screen wipe), updates all 6 stages, KPIs, tree, inventory (`v1 → v2`), all 4 verdicts, and `HTTP 401` proof receipts live, and returns to continuous monitoring once closed.
- **`site/_headers`** applies strict CSP (`default-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.
