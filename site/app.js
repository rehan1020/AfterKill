(function () {
  "use strict";
  const STAGES = ["detected", "killed", "traced", "rotated", "verified", "closed"];
  let DATA = null;
  let replayTimers = [];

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
    counter.textContent = `${eventsSubset.length} / ${DATA.events.length} events`;
    if (!eventsSubset.length) {
      box.appendChild(el("div", { class: "muted", style: "padding:12px;", text: "Replaying recorded eBPF events..." }));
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
      box.appendChild(el("div", { class: "ev-row" + (secHit ? " ev-secret" : (netHit ? " ev-net" : "")) }, [
        el("span", { class: "ev-ts", text: `+${((ev.timestamp_ns - t0) / 1e9).toFixed(3)}s` }),
        el("span", { class: `ev-type t-${ev.event_type}`, text: ev.event_type }),
        el("span", { class: "ev-proc", text: `${ev.comm || "proc"}:${ev.pid}` }),
        el("span", { class: "ev-detail", text: detail }),
        el("span", { class: "ev-ret" + (ev.event_type === "openat" ? (ev.ret >= 0 ? " ok" : " fail") : ""), text: retText }),
      ]));
    }
    box.scrollTop = box.scrollHeight;
  }

  function renderFeedSummary() {
    const fs = DATA.feed_summary;
    const funnel = document.getElementById("funnel");
    funnel.innerHTML = "";
    const steps = [
      { num: fs.raw_sightings, lbl: "Raw Sightings", sub: `across ${fs.sources_monitored} scattered feeds`, cls: "" },
      { num: fs.noise_filtered, lbl: "Noise Filtered", sub: "unmatched unrelated hashes", cls: "" },
      { num: fs.duplicate_sightings_collapsed, lbl: "Duplicates Collapsed", sub: "same key across feeds", cls: "warn" },
      { num: fs.unique_leaked_credentials, lbl: "Unique Leak Alerts", sub: `${fs.noise_reduction_pct}% alert noise reduced`, cls: "hi" },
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
    for (const b of fs.bundles) {
      body.appendChild(el("tr", {}, [
        el("td", { class: "mono", text: b.bundle_id }),
        el("td", { text: b.source }),
        el("td", { class: "mono", text: String(b.entry_count) }),
        el("td", { class: "mono", text: String(b.matched_count) }),
        el("td", { class: "mono", text: String(b.duplicate_sightings_collapsed) }),
        el("td", {}, [el("span", { class: `badge ${b.new_incidents > 0 ? "b-high" : "b-ok"}`, text: String(b.new_incidents) })]),
      ]));
    }
  }

  function renderStaticSections() {
    const m = DATA.metrics;
    const fs = DATA.feed_summary;
    const pairs = [
      ["kpi-sources", String(fs.sources_monitored), "synthetic offline feeds"],
      ["kpi-noise", `${fs.noise_reduction_pct}%`, `${fs.raw_sightings} raw -> ${fs.unique_leaked_credentials} alerts`],
      ["kpi-events", String(m.latest_event_count), `${m.total_events} total across runs`],
      ["kpi-killed", String(m.killed_total), "cgroup-scoped SIGKILL"],
      ["kpi-proofs", `${m.proofs_passed}/${m.proofs_total}`, "HTTP 401 verified"],
      ["kpi-sink", String(m.sink_receipts), "SHA-256 only (no body)"],
    ];
    for (const [id, val, note] of pairs) {
      document.getElementById(id).textContent = val;
      document.getElementById(id + "-note").textContent = note;
    }

    const r = DATA.run;
    const meta = document.getElementById("run-meta");
    meta.innerHTML = "";
    meta.appendChild(el("span", { class: `badge b-${r.status}`, text: r.status }));
    meta.appendChild(el("span", { class: "mono", text: `run=${r.run_id}` }));
    meta.appendChild(el("span", { class: "mono", text: `cgroup=${r.cgroup_id}` }));
    meta.appendChild(el("span", { class: "mono", text: `sink=${r.sink_ip}:${r.sink_port} (internal)` }));

    renderFeedSummary();

    const treeBox = document.getElementById("tree-box");
    treeBox.innerHTML = "";
    for (const t of DATA.trees) treeBox.appendChild(renderTreeNode(t, true));

    const incBody = document.getElementById("incidents-body");
    incBody.innerHTML = "";
    for (const inc of DATA.incidents) {
      const sevBar = el("div", { class: "sev-cell" }, [
        el("div", { class: "sev-bar" }, [el("div", { class: `sev-fill ${inc.severity}`, style: `width:${inc.severity_score}%` })]),
        el("span", { class: "mono", text: `${inc.severity} ${inc.severity_score}` }),
      ]);
      const isLive = inc.provenance === "live_ebpf_podman_run";
      const proofOk = inc.proofs && inc.proofs.length >= 2 && inc.proofs.every(p => p.rejected);
      incBody.appendChild(el("tr", {}, [
        el("td", {}, [el("a", { href: `#incident/${inc.incident_id}`, class: "mono", text: inc.incident_id })]),
        el("td", { class: "mono", text: inc.secret.path }),
        el("td", {}, [el("span", { class: `badge ${isLive ? "b-prov-live" : "b-prov-syn"}`, text: isLive ? "LIVE EBPF" : "SYNTHETIC PS #1" })]),
        el("td", {}, [el("span", { class: `badge b-${inc.verdict}`, text: inc.verdict.replace(/_/g, " ") })]),
        el("td", {}, [sevBar]),
        el("td", {}, [el("span", { class: `badge ${proofOk ? "b-ok" : "b-high"}`, text: proofOk ? "401 PROVEN" : "APPROVAL GATE" })]),
        el("td", {}, [el("span", { class: `badge b-${inc.status}`, text: inc.status })]),
      ]));
    }

    const secBody = document.getElementById("secrets-body");
    secBody.innerHTML = "";
    for (const s of DATA.secrets) {
      secBody.appendChild(el("tr", {}, [
        el("td", { class: "mono", text: s.path }),
        el("td", { text: s.service }),
        el("td", {}, [el("span", { class: `badge b-${s.privilege}`, text: s.privilege })]),
        el("td", { class: "mono", text: shortFp(s.fingerprint) }),
        el("td", {}, [el("span", { class: `badge ${s.status === "rotated" ? "b-ok" : "b-info"}`, text: `${s.status} v${s.active_key_version}` })]),
      ]));
    }

    const auditUl = document.getElementById("audit-list");
    auditUl.innerHTML = "";
    for (const a of DATA.audit) {
      auditUl.appendChild(el("li", { class: "audit-item" }, [
        el("span", { class: "audit-ev", text: a.event.replace(/_/g, " ") }),
        el("span", { class: "audit-ts", text: fmtClock(a.created_at) }),
      ]));
    }

    const sinkBox = document.getElementById("sink-box");
    const sr = DATA.sink_receipts[0];
    sinkBox.textContent = sr
      ? `Internal sink receipt (SHA-256 only, zero payload bytes logged): ${sr.payload_sha256}`
      : "No sink receipt recorded.";

    document.getElementById("capture-note").textContent =
      `Live eBPF snapshot: ${DATA.captured_on} · Threat-intel bundles: synthetic offline JSON · Zero plaintext secrets stored`;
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
    const btn = document.getElementById("replay-btn");
    const dot = document.getElementById("status-dot");
    const st = document.getElementById("status-text");
    btn.disabled = true;
    dot.className = "dot busy";
    st.textContent = "REPLAYING";
    setNotice("Replaying recorded eBPF events and containment stages from real run " + DATA.run.run_id + "...");
    renderStages(0);
    renderEvents([]);

    const stepMs = 130;
    for (let i = 1; i <= DATA.events.length; i++) {
      replayTimers.push(setTimeout(() => {
        renderEvents(DATA.events.slice(0, i));
      }, i * stepMs));
    }

    const totalEvTime = DATA.events.length * stepMs;
    const stageOffsets = [
      Math.floor(totalEvTime * 0.45),
      Math.floor(totalEvTime * 0.65),
      Math.floor(totalEvTime * 0.8),
      Math.floor(totalEvTime * 0.9),
      Math.floor(totalEvTime * 1.0),
      totalEvTime + 350,
    ];
    stageOffsets.forEach((delay, idx) => {
      replayTimers.push(setTimeout(() => {
        renderStages(idx + 1);
        if (idx === stageOffsets.length - 1) {
          btn.disabled = false;
          dot.className = "dot ok";
          st.textContent = "REAL SNAPSHOT";
          setNotice("Replay complete — click any of the 4 verdict incidents to inspect its proof receipt & closure gate.");
        }
      }, delay));
    });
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
    renderStaticSections();
    renderStages(STAGES.length);
    renderEvents(DATA.events);
    setNotice("Showing real eBPF run " + DATA.run.run_id + " + 4-source synthetic PS #1 feed correlation — click Replay Run to animate.");
    document.getElementById("replay-btn").addEventListener("click", startReplay);
    window.addEventListener("hashchange", syncRoute);
    syncRoute();
  }

  init().catch(() => {
    setNotice("Failed to load recorded replay snapshot.");
  });
})();
