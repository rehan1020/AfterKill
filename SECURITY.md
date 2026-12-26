# Security Policy & Threat Model

## Scope
AfterKill v2 is a **local security demonstration and research tool** designed to run inside an isolated Linux environment (such as a Fedora 44 WSL2 VM) using **fake secrets only**.

## Core Safety Invariants
1. **No plaintext secrets stored or logged**: Inventory, SQLite tables, mock auth state, sink receipts, and logs store SHA-256 fingerprints and paths only. `ebpf/probes.py` never reads `write()` buffer contents.
2. **Fake secrets only**: Never place real API keys, SSH keys, or credentials into the sandbox or demo scripts.
3. **Offline by default**: Runtime code makes zero external API, CDN, font, or telemetry requests. Outbound internet access only happens if you explicitly run `start_afterkill.sh` with `cloudflared` installed to open a temporary Quick Tunnel to the dashboard port.
4. **Cgroup-scoped kill switch**: Sandbox termination is double-gated by kernel `kill_cgroups` and user-space `/proc/<pid>/cgroup` matching against the active disposable container's cgroup v2 inode. Protected PIDs (self, PID 1, sensor, dashboard, host shell) are explicitly refused.
5. **Privilege separation**: The web server runs as unprivileged user `afterkill` and sends only fixed JSON commands over a group-restricted Unix domain socket (`/run/afterkill/control.sock`, `0660`).
6. **Hard ML-only guard**: A machine-learning anomaly score alone never triggers automatic secret rotation.
7. **Hardened dashboard surface**: Access-code login (constant-time SHA-256 comparison), HttpOnly `SameSite=Strict` cookies (`Secure` over HTTPS), per-session CSRF tokens, `Content-Security-Policy: default-src 'self'`, per-IP sliding-window rate limiting on login and launch, polling only (no SSE/WebSockets), and zero shell, upload, or free-text inputs.

## Operational Warnings
- Keep the dashboard behind the access code when exposing it via Cloudflare Quick Tunnel, and run `sudo bash scripts/stop_afterkill.sh` immediately after your demo to terminate the tunnel.
- Keep the hosted static demo (`site/`) strictly secret-free; `scripts/export_replay.py` scans exported JSON for plaintext secret patterns and local paths before writing `site/data/replay.json`.
- Do **not** run legacy v1 scripts (`demo/attack_privesc.sh`, `demo/attack_file_exfil.sh`, `demo/benign_workload.sh`) on production hosts or offline environments.
- This demo rotates secrets inside a local loopback `mock_auth` service, not production cloud IAM.

## Reporting a Vulnerability
If you discover a security bug (for example, a secret-leak path, kill-switch scope bypass, or IPC/web auth bypass), please report it privately to the repository maintainer via GitHub Security Advisories before opening a public issue.
