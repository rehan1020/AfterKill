# Contributing to AfterKill v2

Thank you for helping improve AfterKill.

## Non-Negotiable Rules
1. **Offline by default**: No external APIs, CDNs, remote fonts, or telemetry at runtime.
2. **Never store or log secret values**: Store SHA-256 fingerprints and paths only. Never re-introduce `write()` buffer capture in eBPF probes.
3. **Fake secrets only**: All demos and tests must generate or use synthetic fake credentials.
4. **Never let ML-only trigger rotation**: Automatic rotation requires a matched deterministic rule (or breach feed match with rule policy) or explicit human approval.
5. **No unverified claims**: Every claimed capability in code or docs must have a passing test.
6. **Keep the kill switch sandbox-scoped**: Changes to `core/killer.py` or `ebpf/probes.py` must pass the negative test proving sensor/dashboard/shell processes cannot be killed.

## Local Development Setup (Fedora 44 WSL2)
```bash
sudo modprobe kheaders
python3 -m pytest -v
```

## Pull Request Checklist
- [ ] All tests pass in Fedora 44 WSL2 (`python3 -m pytest -v`).
- [ ] No plaintext secrets or generated runtime files (`data/`, `*.db`, logs) are staged.
- [ ] If touching `afterkill/web.py`, confirm zero `http://`/`https://` URLs, zero `EventSource`/`WebSocket`, and zero file-upload/free-text inputs.
- [ ] If touching `site/` or `scripts/export_replay.py`, run `node --check site/app.js`, confirm zero external CDN assets and zero plaintext secrets in `site/data/replay.json`.
- [ ] If touching `ebpf/probes.py` or `afterkill/sandbox.py`, run a live end-to-end demo via `scripts/start_afterkill.sh --no-tunnel` and verify `0` leftover containers via `scripts/stop_afterkill.sh`.
- [ ] Update `README.md` or `docs/ARCHITECTURE.md` if behavior or setup changes.
