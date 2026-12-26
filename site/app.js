(function () {
  "use strict";
  const STAGES = ["detected", "killed", "traced", "rotated", "verified", "closed"];
  let DATA = null;
  let replayTimers = [];
  let ambientTimer = null;
  let ambientPaused = false;
  let isReplaying = false;
  let ambientEvents = [];
  let ambientSeq = 0;
  let extraRawNoise = 0;
  let scanIdx = -1;
  let scanTimer = null;
  let clockTimer = null;
  let liveEpsWindow = 0;
  let liveTotalEvents = 0;
  let currentBundles = [];
  let attackActive = false;
  let realEventsShown = 0;

  // V1-style synthetic ambient telemetry pool (clearly labeled SIM in the UI)
  const SIM_COMMS = ["nginx", "sshd", "python3", "systemd", "postgres", "cron", "node", "journald", "worker"];
  const SIM_PATHS = [
    "/etc/hosts", "/etc/resolv.conf", "/etc/os-release", "/var/log/app.log",
    "/run/nginx.pid", "/usr/lib/python3.14/site.py", "/tmp/cache.tmp", "/proc/uptime",
  ];
  const SIM_CONNS = [
    ["10.89.0.10", 5432], ["10.89.0.12", 6379], ["127.0.0.1", 18081], ["10.89.0.15", 8080],
  ];
  const SIM_EXECS = ["/usr/bin/stat", "/usr/bin/ps", "/usr/sbin/nginx", "/usr/bin/python3", "/bin/sh"];
  const SIM_NOISE_TARGETS = [
    "darkweb-combo-feed", "paste-site-mirror", "stealer-log-archive", "public-repo-leaks",
  ];

  function pick(arr) {
    return arr[Math.floor(Math.random() * arr.length)];
  }

  function makeAmbientEvent() {
    ambientSeq += 1;
    const nowStr = new Date().toTimeString().slice(0, 8);
    const pid = 1100 + Math.floor(Math.random() * 8800);
    const comm = pick(SIM_COMMS);
    const roll = Math.random();
    if (roll < 0.36) {
      return { sim: true, ts: nowStr, event_type: "openat", comm, pid, detail: pick(SIM_PATHS), retText: `fd=${3 + Math.floor(Math.random() * 9)}`, retOk: true };
    }
    if (roll < 0.56) {
      return { sim: true, ts: nowStr, event_type: "read", comm, pid, detail: pick(SIM_PATHS), retText: "SIM", retOk: true };
    }
    if (roll < 0.72) {
      return { sim: true, ts: nowStr, event_type: "write", comm, pid, detail: `fd=${3 + Math.floor(Math.random() * 5)} (buf redacted)`, retText: "SIM", retOk: true };
    }
    if (roll < 0.84) {
      return { sim: true, ts: nowStr, event_type: "exec", comm, pid, detail: pick(SIM_EXECS), retText: "SIM", retOk: true };
    }
    if (roll < 0.94) {
      const [ip, port] = pick(SIM_CONNS);
      return { sim: true, ts: nowStr, event_type: "connect", comm, pid, detail: `${ip}:${port}`, retText: "SIM", retOk: true, warn: false };
    }
    // Occasional synthetic benign noise alert from threat-intel scanner (filtered out)
    return { sim: true, ts: nowStr, event_type: "fork", comm: "feed-scan", pid, detail: `checked ${pick(SIM_NOISE_TARGETS)} (no match)`, retText: "FILTERED", retOk: true, warn: true };
  }

  function renderAmbientFeed() {
    const box = document.getElementById("event-feed");
    const counter = document.getElementById("ev-counter");
    if (!box) return;
    box.innerHTML = "";
    if (attackActive) {
      counter.textContent = `LIVE · ATTACK IN PROGRESS (${realEventsShown}/${DATA ? DATA.events.length : 0} EBPF)`;
    } else if (ambientPaused) {
      counter.textContent = `paused (${ambientEvents.length} shown)`;
    } else {
      counter.textContent = `LIVE · ${ambientSeq} events`;
    }
    for (const ev of ambientEvents) {
      if (ev.marker) {
        box.appendChild(el("div", { class: `ev-marker ${ev.done ? "done" : ""}`.trim(), text: ev.text }));
        continue;
      }
      if (ev.real) {
        const secHit = isSecretPath(ev.path);
        const netHit = ev.event_type === "connect" || ev.event_type === "sendto";
        const detailNode = el("span", { class: "ev-detail" }, [
          document.createTextNode(ev.detail),
          el("span", { class: "ev-tag real", text: "EBPF" }),
        ]);
        box.appendChild(el("div", { class: "ev-row" + (secHit ? " ev-secret" : (netHit ? " ev-net" : "")) }, [
          el("span", { class: "ev-ts", text: ev.ts }),
          el("span", { class: `ev-type t-${ev.event_type}`, text: ev.event_type }),
          el("span", { class: "ev-proc", text: `${ev.comm || "proc"}:${ev.pid}` }),
          detailNode,
          el("span", { class: "ev-ret" + (ev.event_type === "openat" ? (ev.ret >= 0 ? " ok" : " fail") : ""), text: ev.retText }),
        ]));
        continue;
      }
      const rowCls = "ev-row " + (ev.warn ? "ev-sim-warn" : "ev-sim");
      const detailNode = el("span", { class: "ev-detail" }, [
        document.createTextNode(ev.detail),
        el("span", { class: "ev-tag", text: "SIM" }),
      ]);
      box.appendChild(el("div", { class: rowCls }, [
        el("span", { class: "ev-ts", text: ev.ts }),
        el("span", { class: `ev-type t-${ev.event_type}`, text: ev.event_type }),
        el("span", { class: "ev-proc", text: `${ev.comm}:${ev.pid}` }),
        detailNode,
        el("span", { class: "ev-ret" + (ev.retOk ? " ok" : ""), text: ev.retText }),
      ]));
    }
    box.scrollTop = box.scrollHeight;
  }

  function pushLiveFeedEntry(entry) {
    ambientEvents.push(entry);
    ambientSeq += 1;
    if (ambientEvents.length > 90) ambientEvents.shift();
    renderAmbientFeed();
  }

  function updateLiveClock() {
    const clk = document.getElementById("live-clock");
    if (clk) clk.textContent = new Date().toTimeString().slice(0, 8);
  }

  function startScanCycle() {
    if (scanTimer) clearInterval(scanTimer);
    scanTimer = setInterval(() => {
      if (ambientPaused || isReplaying || !DATA) return;
      const bundles = DATA.feed_summary.bundles;
      scanIdx = (scanIdx + 1) % bundles.length;
      // Add occasional benign unmatched noise sighting scanned & discarded live
      const added = Math.random() < 0.75 ? (1 + Math.floor(Math.random() * 2)) : 0;
      extraRawNoise += added;
      const activeBundle = bundles[scanIdx];
      const scanLbl = document.getElementById("scan-status");
      if (scanLbl) {
        scanLbl.textContent = `scanning ${activeBundle.bundle_id} · ${added > 0 ? `+${added} noise filtered` : "no new leaks"}`;
      }
      // Re-render bundles with incremented live raw noise on the active source row
      currentBundles = bundles.map((b, i) => ({
        ...b,
        entry_count: b.entry_count + Math.floor(extraRawNoise / bundles.length) + (extraRawNoise % bundles.length > i ? 1 : 0),
      }));
      const stats = renderFeedBundles(currentBundles, scanIdx);
      setKpi("kpi-noise", `${stats.pct}%`, `${stats.raw} raw -> ${stats.unique} alerts`, false);
    }, 3200);
  }

  function seedAndStartAmbient() {
    if (ambientTimer) clearInterval(ambientTimer);
    if (clockTimer) clearInterval(clockTimer);
    updateLiveClock();
    clockTimer = setInterval(() => {
      updateLiveClock();
      const epsEl = document.getElementById("live-eps");
      if (epsEl) {
        epsEl.textContent = ambientPaused ? "0 evt/s" : (isReplaying ? "8+ evt/s" : `${(1.6 + Math.random() * 1.4).toFixed(1)} evt/s`);
      }
    }, 1000);
    if (!ambientEvents.length) {
      for (let i = 0; i < 18; i++) ambientEvents.push(makeAmbientEvent());
      renderAmbientFeed();
    }
    const dot = document.getElementById("status-dot");
    const st = document.getElementById("status-text");
    if (!isReplaying) {
      dot.className = ambientPaused ? "dot" : "dot ok";
      st.textContent = ambientPaused ? "PAUSED" : "MONITORING";
    }
    ambientTimer = setInterval(() => {
      if (ambientPaused) return;
      // Keep background system traffic gently running even during an attack!
      if (attackActive && Math.random() < 0.65) return;
      ambientEvents.push(makeAmbientEvent());
      liveTotalEvents += 1;
      liveEpsWindow += 1;
      if (ambientEvents.length > 90) ambientEvents.shift();
      renderAmbientFeed();
      if (DATA && !attackActive) {
        setKpi("kpi-events", String(DATA.events.length + liveTotalEvents), `${DATA.metrics.total_events + liveTotalEvents} total (demo stream)`, false);
      }
    }, 550);
    startScanCycle();
  }

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === "class") node.className = v;
        else if (k === "text") node.textContent = v;
        else node.setAttribute(k, v);
      }
    }
    if (children) {
      for (const c of children) {
        if (c == null) continue;
        node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
      }
    }
    return node;
  }

  function shortFp(fp) {
    return fp ? `${fp.slice(0, 12)}...${fp.slice(-8)}` : "-";
  }

  function fmtDelta(ts, base) {
    if (!ts || !base) return "pending";
    return `+${Math.max(0, ts - base).toFixed(2)}s`;
  }

  function fmtClock(ts) {
    return ts ? new Date(ts * 1000).toISOString().slice(11, 19) + " UTC" : "--:--:--";
  }

  function isSecretPath(p) {
    return !!(p && (p.includes("/sandbox/secrets/") || p.endsWith("/.env") || p.includes("id_ed25519")));
  }

  function clearTimers() {
    for (const t of replayTimers) clearTimeout(t);
    replayTimers = [];
  }

  function setNotice(msg) {
    const n = document.getElementById("notice");
    if (!n) return;
    n.hidden = !msg;
    n.textContent = msg || "";
  }

  function setKpi(id, val, note, pulse) {
    const vEl = document.getElementById(id);
    const nEl = document.getElementById(id + "-note");
    if (vEl && vEl.textContent !== val) {
      vEl.textContent = val;
      if (pulse && vEl.parentElement) {
        vEl.parentElement.classList.remove("tick");
        void vEl.parentElement.offsetWidth;
        vEl.parentElement.classList.add("tick");
        replayTimers.push(setTimeout(() => vEl.parentElement.classList.remove("tick"), 320));
      }
    }
    if (nEl && note !== undefined) nEl.textContent = note;
  }

  function renderTreeNode(node, isRoot) {
    const wrapper = el("div", { class: isRoot ? "tree-node tree-root" : "tree-node" });
    const hasSecret = (node.files_read || []).some(f => isSecretPath(f.path));
    const hasNet = (node.connections || []).length > 0;
    const card = el("div", { class: "tree-card" + (hasSecret ? " hit-secret" : (hasNet ? " hit-net" : "")) }, [
      el("div", { class: "tree-head" }, [
        el("span", { class: "tree-pid", text: `PID ${node.pid}` }),
        el("span", { class: "tree-comm", text: node.comm || "proc" }),
        node.exe ? el("span", { class: "tree-exe", text: node.exe }) : null,
      ]),
    ]);
    const tags = el("div", { class: "tree-tags" });
    for (const f of (node.files_read || [])) {
      if (isSecretPath(f.path) || f.path.includes("staged.dat")) {
        tags.appendChild(el("span", { class: "chip secret", text: `READ ${f.path} (fd=${f.ret})` }));
      }
    }
    for (const c of (node.connections || [])) {
      tags.appendChild(el("span", { class: "chip net", text: `${c.event_type.toUpperCase()} ${c.dest_ip}:${c.dest_port}` }));
    }
    if (tags.childNodes.length) card.appendChild(tags);
    wrapper.appendChild(card);
    if (node.children) {
      for (const ch of node.children) wrapper.appendChild(renderTreeNode(ch, false));
    }
    return wrapper;
  }

  function buildPartialTrees(eventsSubset) {
    const byPid = new Map();
    for (const ev of eventsSubset) {
      const pid = ev.pid;
      if (!byPid.has(pid)) {
        byPid.set(pid, {
          pid,
          ppid: ev.ppid || 0,
          comm: ev.comm || "proc",
          exe: "",
          files_read: [],
          connections: [],
          children: [],
        });
      }
      const node = byPid.get(pid);
      if (ev.ppid && !node.ppid && ev.ppid !== pid) node.ppid = ev.ppid;
      if (ev.event_type === "exec" && ev.path) {
        node.exe = ev.path;
        node.comm = ev.path.split("/").pop() || node.comm;
      } else if (ev.event_type === "openat" && ev.ret >= 0 && ev.path) {
        node.files_read.push({ path: ev.path, ret: ev.ret });
      } else if ((ev.event_type === "connect" || ev.event_type === "sendto") && ev.dest_ip) {
        node.connections.push({ event_type: ev.event_type, dest_ip: ev.dest_ip, dest_port: ev.dest_port });
      }
    }
    const roots = [];
    for (const [pid, node] of byPid.entries()) {
      if (byPid.has(node.ppid) && node.ppid !== pid) byPid.get(node.ppid).children.push(node);
      else roots.push(node);
    }
    return roots;
  }

  function renderTrees(trees) {
    const treeBox = document.getElementById("tree-box");
    treeBox.innerHTML = "";
    if (!trees || !trees.length) {
      treeBox.appendChild(el("div", { class: "muted", text: "Waiting for fork/exec telemetry..." }));
      return;
    }
    for (const t of trees) treeBox.appendChild(renderTreeNode(t, true));
  }

  function renderStages(visibleCount) {
    const box = document.getElementById("stages");
    box.innerHTML = "";
    const run = DATA.run;
    for (let i = 0; i < STAGES.length; i++) {
      const st = STAGES[i];
      const done = i < visibleCount;
      const active = i === visibleCount && visibleCount < STAGES.length;
      const cls = "stage" + (done ? " done" : (active ? " active" : ""));
      box.appendChild(el("div", { class: cls }, [
        el("div", { class: "stage-num", text: `0${i + 1}` }),
        el("div", { class: "stage-name", text: st }),
        el("small", { class: "stage-time", text: done ? fmtDelta(run.stages[st], run.started_at) : (active ? "running" : "pending") }),
      ]));
    }
  }

  function renderEvents(eventsSubset) {
    const box = document.getElementById("event-feed");
    const counter = document.getElementById("ev-counter");
    box.innerHTML = "";
    counter.textContent = `REAL EBPF · ${eventsSubset.length} / ${DATA.events.length} events`;
    if (!eventsSubset.length) {
      box.appendChild(el("div", { class: "muted", style: "padding:12px;", text: "Waiting for eBPF kernel events..." }));
      return;
    }
    const t0 = DATA.events[0].timestamp_ns;
    for (const ev of eventsSubset) {
      const secHit = isSecretPath(ev.path);
      const netHit = ev.event_type === "connect" || ev.event_type === "sendto";
      let detail = ev.path || "";
      if (netHit) detail = ev.dest_ip ? `${ev.dest_ip}:${ev.dest_port}` : "(socket)";
      if (ev.event_type === "fork") detail = `forked child -> ${ev.pid}`;
      const retText = ev.event_type === "openat" ? (ev.ret >= 0 ? `fd=${ev.ret}` : `err=${ev.ret}`) : "";
      const detailNode = el("span", { class: "ev-detail" }, [
        document.createTextNode(detail),
        el("span", { class: "ev-tag real", text: "EBPF" }),
      ]);
      box.appendChild(el("div", { class: "ev-row" + (secHit ? " ev-secret" : (netHit ? " ev-net" : "")) }, [
        el("span", { class: "ev-ts", text: `+${((ev.timestamp_ns - t0) / 1e9).toFixed(3)}s` }),
        el("span", { class: `ev-type t-${ev.event_type}`, text: ev.event_type }),
        el("span", { class: "ev-proc", text: `${ev.comm || "proc"}:${ev.pid}` }),
        detailNode,
        el("span", { class: "ev-ret" + (ev.event_type === "openat" ? (ev.ret >= 0 ? " ok" : " fail") : ""), text: retText }),
      ]));
    }
    box.scrollTop = box.scrollHeight;
  }

  function renderFeedBundles(bundleSubset, activeIdx) {
    const raw = bundleSubset.reduce((s, b) => s + b.entry_count, 0);
    const matched = bundleSubset.reduce((s, b) => s + b.matched_count, 0);
    const dups = bundleSubset.reduce((s, b) => s + b.duplicate_sightings_collapsed, 0);
    const unique = bundleSubset.reduce((s, b) => s + b.new_incidents, 0);
    const noise = raw - matched;
    const pct = raw > 0 ? (((raw - unique) / raw) * 100).toFixed(1) : "0.0";

    const funnel = document.getElementById("funnel");
    funnel.innerHTML = "";
    const steps = [
      { num: raw, lbl: "Raw Sightings", sub: `across ${bundleSubset.length} / ${DATA.feed_summary.sources_monitored} feeds`, cls: "" },
      { num: noise, lbl: "Noise Filtered", sub: "unmatched unrelated hashes", cls: "" },
      { num: dups, lbl: "Duplicates Collapsed", sub: "same key across feeds", cls: "warn" },
      { num: unique, lbl: "Unique Leak Alerts", sub: `${pct}% alert noise reduced`, cls: "hi" },
    ];
    for (const s of steps) {
      funnel.appendChild(el("div", { class: `funnel-step ${s.cls}`.trim() }, [
        el("div", { class: "funnel-num", text: String(s.num) }),
        el("div", { class: "funnel-lbl", text: s.lbl }),
        el("div", { class: "funnel-sub", text: s.sub }),
      ]));
    }

    const body = document.getElementById("feeds-body");
    body.innerHTML = "";
    if (!bundleSubset.length) {
      body.appendChild(el("tr", {}, [el("td", { colspan: "6", class: "muted", text: "Scanning scattered threat-intel feeds..." })]));
      return { raw, noise, dups, unique, pct };
    }
    bundleSubset.forEach((b, i) => {
      body.appendChild(el("tr", { class: i === activeIdx ? "scan-active" : "" }, [
        el("td", { class: "mono", text: b.bundle_id }),
        el("td", { text: b.source }),
        el("td", { class: "mono", text: String(b.entry_count) }),
        el("td", { class: "mono", text: String(b.matched_count) }),
        el("td", { class: "mono", text: String(b.duplicate_sightings_collapsed) }),
        el("td", {}, [el("span", { class: `badge ${b.new_incidents > 0 ? "b-high" : "b-ok"}`, text: String(b.new_incidents) })]),
      ]));
    });
    return { raw, noise, dups, unique, pct };
  }

  function renderIncidents(incidents, stagePhase) {
    // stagePhase: "empty" | "detected" | "verified" | "closed"
    const incBody = document.getElementById("incidents-body");
    incBody.innerHTML = "";
    if (!incidents.length) {
      incBody.appendChild(el("tr", {}, [el("td", { colspan: "7", class: "muted", text: "Correlating feed matches with host process tree..." })]));
      return;
    }
    for (const inc of incidents) {
      const sevBar = el("div", { class: "sev-cell" }, [
        el("div", { class: "sev-bar" }, [el("div", { class: `sev-fill ${inc.severity}`, style: `width:${inc.severity_score}%` })]),
        el("span", { class: "mono", text: `${inc.severity} ${inc.severity_score}` }),
      ]);
      const isLive = inc.provenance === "live_ebpf_podman_run";
      const hasProofs = inc.proofs && inc.proofs.length >= 2 && inc.proofs.every(p => p.rejected);

      let proofLabel = "APPROVAL GATE";
      let proofCls = "b-high";
      let statusLabel = inc.status;
      if (stagePhase === "detected") {
        proofLabel = hasProofs ? "PENDING ROTATE" : "APPROVAL GATE";
        statusLabel = inc.verdict === "WATCH" ? "AWAITING_APPROVAL" : "OPEN";
      } else if (stagePhase === "verified") {
        proofLabel = hasProofs ? "401 PROVEN" : "APPROVAL GATE";
        proofCls = hasProofs ? "b-ok" : "b-high";
        statusLabel = inc.verdict === "WATCH" ? "AWAITING_APPROVAL" : "VERIFIED";
      } else {
        proofLabel = hasProofs ? "401 PROVEN" : "APPROVAL GATE";
        proofCls = hasProofs ? "b-ok" : "b-high";
      }

      incBody.appendChild(el("tr", {}, [
        el("td", {}, [el("a", { href: `#incident/${inc.incident_id}`, class: "mono", text: inc.incident_id })]),
        el("td", { class: "mono", text: inc.secret.path }),
        el("td", {}, [el("span", { class: `badge ${isLive ? "b-prov-live" : "b-prov-syn"}`, text: isLive ? "LIVE EBPF" : "SYNTHETIC PS #1" })]),
        el("td", {}, [el("span", { class: `badge b-${inc.verdict}`, text: inc.verdict.replace(/_/g, " ") })]),
        el("td", {}, [sevBar]),
        el("td", {}, [el("span", { class: `badge ${proofCls}`, text: proofLabel })]),
        el("td", {}, [el("span", { class: `badge b-${statusLabel}`, text: statusLabel })]),
      ]));
    }
  }

  function renderSecrets(rotated) {
    const secBody = document.getElementById("secrets-body");
    secBody.innerHTML = "";
    for (const s of DATA.secrets) {
      const showRotated = rotated && s.status === "rotated";
      secBody.appendChild(el("tr", {}, [
        el("td", { class: "mono", text: s.path }),
        el("td", { text: s.service }),
        el("td", {}, [el("span", { class: `badge b-${s.privilege}`, text: s.privilege })]),
        el("td", { class: "mono", text: shortFp(s.fingerprint) }),
        el("td", {}, [el("span", {
          class: `badge ${showRotated ? "b-ok" : "b-info"}`,
          text: showRotated ? `rotated v${s.active_key_version}` : "active v1",
        })]),
      ]));
    }
  }

  function renderAudit(auditSubset) {
    const auditUl = document.getElementById("audit-list");
    auditUl.innerHTML = "";
    if (!auditSubset.length) {
      auditUl.appendChild(el("li", { class: "muted", text: "Waiting for containment transitions..." }));
      return;
    }
    for (const a of auditSubset) {
      auditUl.appendChild(el("li", { class: "audit-item" }, [
        el("span", { class: "audit-ev", text: a.event.replace(/_/g, " ") }),
        el("span", { class: "audit-ts", text: fmtClock(a.created_at) }),
      ]));
    }
  }

  function renderSink(show) {
    const sinkBox = document.getElementById("sink-box");
    const sr = DATA.sink_receipts[0];
    if (!show) {
      sinkBox.textContent = "Internal sink waiting for sandboxed exfiltration connection...";
    } else if (sr) {
      sinkBox.textContent = `Internal sink receipt (SHA-256 only, zero payload bytes logged): ${sr.payload_sha256}`;
    } else {
      sinkBox.textContent = "No sink receipt recorded.";
    }
  }

  function totalScenarioProofs() {
    return DATA.incidents.reduce((s, i) => s + (i.proofs ? i.proofs.length : 0), 0);
  }

  function renderFullSnapshot() {
    const fs = DATA.feed_summary;
    const totalProofs = totalScenarioProofs();
    const runKilled = (DATA.run.summary && DATA.run.summary.killed_pids) ? DATA.run.summary.killed_pids.length : 0;

    setKpi("kpi-sources", String(fs.sources_monitored), "synthetic offline feeds", false);
    setKpi("kpi-noise", `${fs.noise_reduction_pct}%`, `${fs.raw_sightings} raw -> ${fs.unique_leaked_credentials} alerts`, false);
    setKpi("kpi-events", String(DATA.events.length), `${DATA.metrics.total_events} total across runs`, false);
    setKpi("kpi-killed", String(runKilled), `${DATA.metrics.killed_total} total across runs`, false);
    setKpi("kpi-proofs", `${totalProofs}/${totalProofs}`, "HTTP 401 verified", false);
    setKpi("kpi-sink", String(DATA.sink_receipts.length), `${DATA.metrics.sink_receipts} total (SHA-256 only)`, false);

    const r = DATA.run;
    const meta = document.getElementById("run-meta");
    meta.innerHTML = "";
    meta.appendChild(el("span", { class: `badge b-${r.status}`, text: r.status }));
    meta.appendChild(el("span", { class: "mono", text: `run=${r.run_id}` }));
    meta.appendChild(el("span", { class: "mono", text: `cgroup=${r.cgroup_id}` }));
    meta.appendChild(el("span", { class: "mono", text: `sink=${r.sink_ip}:${r.sink_port} (internal)` }));

    renderFeedBundles(fs.bundles);
    renderIncidents(DATA.incidents, "closed");
    renderStages(STAGES.length);
    if (isReplaying) renderEvents(DATA.events);
    renderTrees(DATA.trees);
    renderSecrets(true);
    renderAudit(DATA.audit);
    renderSink(true);

    document.getElementById("capture-note").textContent =
      `Demo mode · Live ambient stream & periodic feed scans simulated in browser · Attack capture, tree & HTTP 401 proofs exported from real ${DATA.captured_on} · Zero secrets stored`;
  }

  function renderReceipt(incId) {
    const r = DATA.incidents.find(i => i.incident_id === incId);
    const root = document.getElementById("receipt-root");
    root.innerHTML = "";
    if (!r) {
      root.appendChild(el("div", { class: "card", text: "Incident not found in snapshot." }));
      return;
    }

    root.appendChild(el("div", { class: "card" }, [
      el("div", { class: "card-head" }, [
        el("h2", { text: `Incident Receipt — ${r.incident_id}` }),
        el("span", { class: `badge b-${r.status}`, text: r.status }),
      ]),
      el("div", { class: "meta-row" }, [
        el("span", { class: `badge b-${r.verdict}`, text: r.verdict.replace(/_/g, " ") }),
        el("span", { class: `badge b-${r.severity}`, text: `${r.severity} (${r.severity_score}/100)` }),
        el("span", { class: `badge ${r.provenance === "live_ebpf_podman_run" ? "b-prov-live" : "b-prov-syn"}`, text: r.provenance === "live_ebpf_podman_run" ? "LIVE EBPF RUN" : "SYNTHETIC PS #1 SCENARIO" }),
        el("span", { text: `Breach Feed: ${r.breach_match ? "MATCH" : "NO MATCH"}` }),
        el("span", { text: `Host Read: ${r.host_read ? "YES" : "NO"}` }),
        el("span", { text: `Outbound Connect: ${r.host_connect ? "YES" : "NO"}` }),
        el("span", { text: `Rule Match: ${r.rule_matched ? "YES" : "NO"}` }),
        el("span", { text: `Recommended: ${r.recommended_action}` }),
      ]),
    ]));

    const proofGrid = el("div", { class: "proof-grid" });
    if (r.proofs && r.proofs.length) {
      for (const p of r.proofs) {
        proofGrid.appendChild(el("div", { class: "proof-card pass" }, [
          el("div", { class: "kpi-label", text: p.proof_type.replace(/_/g, " ") }),
          el("div", { class: "proof-code", text: `HTTP ${p.http_status}` }),
          el("div", { class: "muted", text: `REJECTED (PROVEN DEAD) — ${p.detail}` }),
          el("div", { class: "mono muted", style: "margin-top:4px;", text: `old_fp=${shortFp(p.old_ref_fingerprint)}` }),
        ]));
      }
    } else {
      proofGrid.appendChild(el("div", { class: "muted", text: "No rotation executed — human approval required before rotating or closing." }));
    }

    root.appendChild(el("div", { class: "card" }, [
      el("div", { class: "card-head" }, [
        el("h2", { text: "Rejection Proof Gate" }),
        el("span", { class: `badge ${r.can_close ? "b-ok" : "b-err"}`, text: r.can_close ? "GATE SATISFIED" : "BLOCKED" }),
      ]),
      proofGrid,
      el("div", {
        class: "notice " + (r.can_close ? "ok" : "err"),
        text: r.can_close
          ? "Closure gate satisfied: both the old secret and the old session token were rejected after rotation."
          : "Blocked from closing: " + (r.closure_block_reasons || []).join("; "),
      }),
    ]));

    root.appendChild(el("div", { class: "grid-2" }, [
      el("div", { class: "card" }, [
        el("div", { class: "card-head" }, [el("h2", { text: "Secret Reached (Fingerprints Only)" })]),
        el("div", { class: "table-wrap" }, [
          el("table", {}, [el("tbody", {}, [
            el("tr", {}, [el("th", { text: "Path" }), el("td", { class: "mono", text: r.secret.path })]),
            el("tr", {}, [el("th", { text: "Owner / Service" }), el("td", { text: `${r.secret.owner} / ${r.secret.service}` })]),
            el("tr", {}, [el("th", { text: "Privilege" }), el("td", {}, [el("span", { class: `badge b-${r.secret.privilege}`, text: r.secret.privilege })])]),
            el("tr", {}, [el("th", { text: "Exposed SHA-256" }), el("td", { class: "mono", text: r.secret.original_fingerprint })]),
            el("tr", {}, [el("th", { text: "Current SHA-256" }), el("td", { class: "mono", text: `${r.secret.fingerprint} (v${r.secret.active_key_version})` })]),
          ])]),
        ]),
      ]),
      el("div", { class: "card" }, [
        el("div", { class: "card-head" }, [el("h2", { text: "Attributed Process Tree" })]),
        el("div", { class: "tree" }, [r.process_tree ? renderTreeNode(r.process_tree, true) : el("div", { class: "muted", text: "No host process tree observed (breach feed match only — UNKNOWN ORIGIN)." })]),
      ]),
    ]));

    const actRows = r.actions.map(a =>
      el("tr", {}, [
        el("td", { class: "mono", text: fmtClock(a.created_at) }),
        el("td", { class: "mono", text: a.action_type }),
        el("td", {}, [el("span", { class: `badge ${a.status === "done" ? "b-ok" : "b-high"}`, text: a.status })]),
        el("td", { class: "mono", text: JSON.stringify(a.detail) }),
      ])
    );
    root.appendChild(el("div", { class: "card" }, [
      el("div", { class: "card-head" }, [el("h2", { text: "Containment Action Log" })]),
      el("div", { class: "table-wrap" }, [
        el("table", {}, [
          el("thead", {}, [el("tr", {}, [el("th", { text: "Time" }), el("th", { text: "Action" }), el("th", { text: "Status" }), el("th", { text: "Details (No Secret Values)" })])]),
          el("tbody", {}, actRows),
        ]),
      ]),
    ]));
  }

  function startReplay() {
    clearTimers();
    isReplaying = true;
    attackActive = true;
    realEventsShown = 0;
    extraRawNoise = 0;
    scanIdx = -1;
    const btn = document.getElementById("replay-btn");
    const dot = document.getElementById("status-dot");
    const st = document.getElementById("status-text");
    const totalProofs = totalScenarioProofs();
    const runKilled = (DATA.run.summary && DATA.run.summary.killed_pids) ? DATA.run.summary.killed_pids.length : 0;

    btn.disabled = true;
    btn.textContent = "Attack Active...";
    dot.className = "dot alert";
    st.textContent = "ATTACK DETECTED";
    setNotice("Attack launched over the running live system — real Fedora 44 eBPF events injecting into stream...");

    // Inject attack banner directly into the LIVE running stream (do NOT wipe it!)
    pushLiveFeedEntry({
      marker: true,
      done: false,
      text: `━━ ATTACK DETECTED · RUN ${DATA.run.run_id} (REAL EBPF TRACE) ━━`,
    });

    // Reset containment metrics & panels to watch live reaction over the running host
    setKpi("kpi-sources", `0/${DATA.feed_summary.sources_monitored}`, "correlating feeds...", false);
    setKpi("kpi-noise", "0.0%", "0 raw -> 0 alerts", false);
    setKpi("kpi-killed", "0", "awaiting kill switch", false);
    setKpi("kpi-proofs", `0/${totalProofs}`, "pending rotation", false);
    setKpi("kpi-sink", "0", "awaiting sink hash", false);
    renderFeedBundles([]);
    renderIncidents([], "empty");
    renderStages(0);
    renderTrees([]);
    renderSecrets(false);
    renderAudit([]);
    renderSink(false);

    // Phase 1: Scattered threat-intel feeds roll in while attack runs
    DATA.feed_summary.bundles.forEach((_, idx) => {
      replayTimers.push(setTimeout(() => {
        const sub = DATA.feed_summary.bundles.slice(0, idx + 1);
        const stats = renderFeedBundles(sub, idx);
        setKpi("kpi-sources", `${sub.length}/${DATA.feed_summary.sources_monitored}`, "synthetic offline feeds", true);
        setKpi("kpi-noise", `${stats.pct}%`, `${stats.raw} raw -> ${stats.unique} alerts`, true);
      }, 240 + idx * 260));
    });

    // Phase 2: Stream REAL eBPF attack events RIGHT INTO the running live feed + build tree live
    const evStart = 600;
    const evStep = 135;
    const t0 = DATA.events[0].timestamp_ns;
    for (let i = 1; i <= DATA.events.length; i++) {
      replayTimers.push(setTimeout(() => {
        const ev = DATA.events[i - 1];
        const sub = DATA.events.slice(0, i);
        realEventsShown = i;
        liveTotalEvents += 1;
        const netHit = ev.event_type === "connect" || ev.event_type === "sendto";
        let detail = ev.path || "";
        if (netHit) detail = ev.dest_ip ? `${ev.dest_ip}:${ev.dest_port}` : "(socket)";
        if (ev.event_type === "fork") detail = `forked child -> ${ev.pid}`;
        const retText = ev.event_type === "openat" ? (ev.ret >= 0 ? `fd=${ev.ret}` : `err=${ev.ret}`) : "";
        pushLiveFeedEntry({
          real: true,
          ts: `+${((ev.timestamp_ns - t0) / 1e9).toFixed(3)}s`,
          event_type: ev.event_type,
          comm: ev.comm,
          pid: ev.pid,
          path: ev.path,
          detail,
          ret: ev.ret,
          retText,
        });
        renderTrees(buildPartialTrees(sub));
        setKpi("kpi-events", String(DATA.events.length + liveTotalEvents), `${DATA.metrics.total_events + liveTotalEvents} total (live)`, i % 4 === 0 || i === DATA.events.length);
        if (i === DATA.events.length) {
          renderTrees(DATA.trees);
        }
      }, evStart + i * evStep));
    }

    const evEnd = evStart + DATA.events.length * evStep;

    // Phase 3: Stage 01 detected
    replayTimers.push(setTimeout(() => {
      renderStages(1);
      renderAudit(DATA.audit.slice(0, 1));
      setNotice("Stage 01 DETECTED: secret reads (.env + id_ed25519) + outbound connect spotted on live host.");
    }, evEnd - 1100));

    // Phase 4: Stage 02 killed + sink receipt hash
    replayTimers.push(setTimeout(() => {
      dot.className = "dot busy";
      st.textContent = "CONTAINING";
      btn.textContent = "Containing...";
      renderStages(2);
      setKpi("kpi-killed", String(runKilled), `${DATA.metrics.killed_total} total across runs`, true);
      setKpi("kpi-sink", String(DATA.sink_receipts.length), "SHA-256 only (no body)", true);
      renderSink(true);
      setNotice("Stage 02 KILLED: cgroup-scoped SIGKILL terminated attack tree — live host services keep running.");
    }, evEnd - 250));

    // Phase 5: Stage 03 traced + correlate all 4 verdicts
    replayTimers.push(setTimeout(() => {
      renderStages(3);
      renderIncidents(DATA.incidents, "detected");
      renderAudit(DATA.audit.slice(0, Math.min(2, DATA.audit.length)));
      setNotice("Stage 03 TRACED: all 4 verdicts correlated (CONFIRMED PATH, PRE LEAK WARNING, UNKNOWN ORIGIN, WATCH).");
    }, evEnd + 350));

    // Phase 6: Stage 04 rotated
    replayTimers.push(setTimeout(() => {
      renderStages(4);
      renderSecrets(true);
      renderAudit(DATA.audit.slice(0, Math.min(4, DATA.audit.length)));
      setNotice("Stage 04 ROTATED: compromised keys rotated and active sessions revoked.");
    }, evEnd + 950));

    // Phase 7: Stage 05 verified
    replayTimers.push(setTimeout(() => {
      renderStages(5);
      renderIncidents(DATA.incidents, "verified");
      setKpi("kpi-proofs", `${totalProofs}/${totalProofs}`, "HTTP 401 verified", true);
      renderAudit(DATA.audit.slice(0, Math.min(5, DATA.audit.length)));
      setNotice("Stage 05 VERIFIED: old secrets and old sessions returned HTTP 401.");
    }, evEnd + 1500));

    // Phase 8: Stage 06 closed — mark end right in the running stream and keep monitoring live
    replayTimers.push(setTimeout(() => {
      renderFullSnapshot();
      setKpi("kpi-events", String(DATA.events.length + liveTotalEvents), `${DATA.metrics.total_events + liveTotalEvents} total (live)`, false);
      pushLiveFeedEntry({
        marker: true,
        done: true,
        text: `━━ CONTAINED & VERIFIED · HTTP 401 PROVEN · MONITORING RESUMED ━━`,
      });
      attackActive = false;
      isReplaying = false;
      btn.disabled = false;
      btn.textContent = "Launch Attack Demo";
      dot.className = ambientPaused ? "dot" : "dot ok";
      st.textContent = ambientPaused ? "PAUSED" : "MONITORING";
      setNotice("Attack contained over live stream — all 6 stages verified (HTTP 401). Continuous monitoring active.");
    }, evEnd + 2100));
  }

  function syncRoute() {
    const hash = window.location.hash || "#dashboard";
    const dash = document.getElementById("dashboard-view");
    const rcpt = document.getElementById("receipt-view");
    if (hash.startsWith("#incident/")) {
      dash.hidden = true;
      rcpt.hidden = false;
      renderReceipt(hash.slice("#incident/".length));
      window.scrollTo(0, 0);
    } else {
      rcpt.hidden = true;
      dash.hidden = false;
    }
  }

  async function init() {
    const resp = await fetch("./data/replay.json", { cache: "no-store" });
    DATA = await resp.json();
    renderFullSnapshot();
    seedAndStartAmbient();
    setNotice("Continuous demo monitoring active — click Launch Attack Demo to trigger a full multi-process exfiltration, kill, rotation, and HTTP 401 proof sequence.");
    document.getElementById("replay-btn").addEventListener("click", startReplay);
    const toggleBtn = document.getElementById("feed-toggle-btn");
    if (toggleBtn) {
      toggleBtn.addEventListener("click", () => {
        ambientPaused = !ambientPaused;
        toggleBtn.textContent = ambientPaused ? "Resume" : "Pause";
        if (!isReplaying) {
          document.getElementById("status-dot").className = ambientPaused ? "dot" : "dot ok";
          document.getElementById("status-text").textContent = ambientPaused ? "PAUSED" : "MONITORING";
          renderAmbientFeed();
        }
      });
    }
    window.addEventListener("hashchange", syncRoute);
    syncRoute();
  }

  init().catch(() => {
    setNotice("Failed to load recorded replay snapshot.");
  });
})();
