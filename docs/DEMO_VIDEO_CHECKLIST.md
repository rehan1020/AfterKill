# Backup Demo Video Checklist

Use this checklist to record a clean 2–3 minute backup demo video in case live Wi-Fi or tunnel access fails during presentation.

## Before Recording
- [ ] Start WSL2 Fedora 44 and verify free disk/RAM (`free -h`, `podman ps -a` shows 0 leftover containers).
- [ ] Run `python3 -m pytest -v` and confirm all tests pass.
- [ ] Start stack: `sudo bash scripts/start_afterkill.sh` (or `--no-tunnel` if offline).
- [ ] Note the generated **Access Code** and confirm the dashboard loads cleanly on desktop and mobile-sized viewport (`390×844`).
- [ ] Close unrelated browser tabs/notifications; increase screen zoom to ~110–125% for legibility.

## Shot List
1. **Intro (10–15s)**: Show the AfterKill v2 title, PS #1 framing (*Dark-Web Leak & Exposed-Credential Early Warning System*), and tagline: *"Killing the process doesn’t un-steal the key."*
2. **Access Gate / Live Hosted Backup (10s)**: Show the live local `/login` gate (or mention the 24/7 hosted demo at `https://afterkill.rehan01shashi.workers.dev`), noting one button only, no shell/upload/free-text, offline/no-CDN.
3. **Launch Attack Demo (30–45s)**: Click **Launch Attack Demo** once. Capture the live polling stages flipping green in order: `detected` → `killed` → `traced` → `rotated` → `verified` → `closed`.
4. **Process Tree (20s)**: Show the unified multi-process tree (`crun`/`sh` → `cat` reading `/sandbox/secrets/.env` and `/sandbox/secrets/id_ed25519` → `nc` connecting to internal sink IP:9000 over 2.3s later).
5. **Verdicts Side-by-Side (20s)**: Highlight `.env` (`CONFIRMED PATH`, `critical`) and `id_ed25519` (`PRE LEAK WARNING`, `high`), both `CLOSED`.
6. **Incident Receipt & Proof Gate (25s)**: Open `/incident/<id>` for the `CONFIRMED PATH` incident. Show:
   - Path + SHA-256 fingerprints only (no plaintext secret values)
   - Actions taken (`rotate_secret`, `revoke_sessions`)
   - Rejection proofs: `old_secret_rejected` → `HTTP 401`, `old_session_rejected` → `HTTP 401`
   - "Closure gate satisfied" notice
7. **Safety & Cleanup Proof (20s)**: Switch to terminal showing:
   - `ps` showing `sensor_daemon` as `root` and `web` as non-root `afterkill`
   - `podman ps -aq --filter name=afterkill-sbx-` returning `0`
   - Run `sudo bash scripts/stop_afterkill.sh` and show the public tunnel URL no longer responds.

## Post-Recording
- [ ] Verify video audio is clear and text/hashes are readable at 1080p.
- [ ] Confirm no real credentials, personal emails, or active access codes appear unintentionally in the recording.
- [ ] Save a local offline copy ready for playback without internet.
