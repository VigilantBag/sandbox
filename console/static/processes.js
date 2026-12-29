/* Processes tab: live process list of code_worker, runs, and the per-run process graph.
   Uses helpers from console.js ($, $$, esc, api, fmtBytes, fmtDur, ago, clock, identicon, shortId, showTip, hideTip, S, css). */
"use strict";
(() => {
  const P = { runs: [], sel: null, run: null, follow: true, plumbing: false, psScope: "sandbox", lastFetch: 0, lastTop: 0, lastHash: 0, hashScope: "exec", view: null, firstSel: true, hashTimer: null };
  const PLUMB = (p) => p.name === "socat" && /TCP-LISTEN:(3128|1080)/.test(p.cmd);

  // ------------------------------------------------------------ icons
  function glyphFor(name) {
    const n = (name || "").toLowerCase();
    if (/^(ba|da|z|k|c)?sh$|^busybox$/.test(n)) return ">_";
    if (n.startsWith("python") || n === "pip" || n === "pip3") return "Py";
    if (n === "node" || n === "npm" || n === "npx") return "JS";
    if (/^(curl|wget|yt-dlp|git-remote-https?)$/.test(n)) return "⇣";
    if (n === "git" || n.startsWith("git-")) return "git";
    if (/^(ffmpeg|ffprobe|sox|lame)$/.test(n)) return "▶";
    if (/^(tar|gzip|zip|unzip|7z|xz|zstd|bzip2)$/.test(n)) return "▣";
    if (/^(gcc|g\+\+|cc|cc1|cc1plus|make|cmake|ld|as|collect2)$/.test(n)) return "⚙";
    if (/^(pandoc|typst|gs|pdftotext|pdftoppm)$/.test(n)) return "¶";
    return "◆";
  }
  const statusOf = (p) => (p.signal ? "sig" : p.exit == null ? (p.end ? "done" : "run") : p.exit === 0 ? "ok" : "fail");
  const STATUS_COLOR = { ok: "var(--ok)", fail: "var(--warn)", sig: "var(--bad)", run: "var(--air)", done: "var(--ink-3)" };
  const argsOf = (p) => { const c = (p.cmd || "").trim(); const i = c.indexOf(" "); return i < 0 ? "" : c.slice(i + 1); };
  const base = (path) => path.split("/").pop();
  const fmtSpan = (s) => (s < 1 ? `${Math.max(1, Math.round(s * 1000))} ms` : fmtDur(s));

  // ------------------------------------------------------------ runs list
  function runItemHTML(e) {
    const st = e.running ? "run" : e.gone ? "done" : e.signal ? "sig" : e.exit === 0 ? "ok" : e.exit == null ? "done" : "fail";
    const dur = (e.end || Date.now() / 1000) - e.start;
    const sev = e.severity ? `<span class="sev sev-${e.severity}">${e.severity}</span>` : "";
    return `<li><button class="run ${P.sel === e.id ? "on" : ""} ${e.running ? "live-run" : ""}" data-run="${esc(e.id)}">
      <span class="dot" style="background:${STATUS_COLOR[st]}"></span>
      <span class="rid">${e.ws ? `<span class="ws-ico">${identicon(e.ws, 18)}</span>` : ""}${esc(clock(e.start))} · ${esc(fmtSpan(dur))}${sev}</span>
      <code class="rc">${esc((e.command || "(command not captured)").replace(/\s+/g, " ").slice(0, 140))}</code>
      <span class="rcount"><b>${e.procs}</b> proc · <b>${e.net}</b> net · <b>${e.files}</b> files${e.alerts ? ` · <b class="st-flag">${e.alerts}</b> alerts` : ""}</span></button></li>`;
  }
  window.runItemHTML = runItemHTML;

  function renderRuns() {
    const q = ($("#run-q").value || "").toLowerCase();
    const list = P.runs.filter((e) => !q || (e.command || "").toLowerCase().includes(q));
    $("#runs").innerHTML = list.length ? list.slice(0, 150).map(runItemHTML).join("") : `<li>${emptyArt("No runs yet. Every command the AI runs in the sandbox appears here.")}</li>`;
    $$("#runs [data-run]").forEach((b) => (b.onclick = () => { P.follow = false; $("#run-follow").classList.remove("on"); openRun(b.dataset.run); }));
  }

  async function fetchRuns() {
    try {
      const r = await api("/api/executions");
      const newest = r.executions[0];
      const fresh = newest && P.runs[0] && newest.id !== P.runs[0].id;
      P.runs = r.executions;
      renderRuns();
      if (newest && (P.firstSel || (P.follow && fresh))) { P.firstSel = false; openRun(newest.id, true); }
      else if (P.sel && P.runs.find((e) => e.id === P.sel)?.running) openRun(P.sel, true);   // keep a live run updating
    } catch {}
  }

  // ------------------------------------------------------------ live process list
  async function fetchTop() {
    try {
      const r = await api("/api/live");
      renderPs(r);
    } catch {}
  }
  function renderPs(r) {
    const procs = r.processes || [], byPid = new Map(procs.map((p) => [p.pid, p])), kids = new Map();
    procs.forEach((p) => { if (!kids.has(p.ppid)) kids.set(p.ppid, []); kids.get(p.ppid).push(p); });
    const isBwrap = (p) => /^bwrap\b/.test(p.cmd);
    const inSandbox = (p) => { for (let q = byPid.get(p.ppid), n = 0; q && n < 40; q = byPid.get(q.ppid), n++) if (isBwrap(q)) return true; return false; };
    const roots = procs.filter((p) => !byPid.has(p.ppid));
    const rows = [];
    const walk = (p, depth) => {
      const sb = inSandbox(p);
      if (P.psScope === "all" || sb) rows.push({ p, depth: P.psScope === "all" ? depth : depth, sb });
      (kids.get(p.pid) || []).sort((a, b) => a.pid - b.pid).forEach((c) => walk(c, depth + 1));
    };
    roots.forEach((p) => walk(p, 0));
    const minDepth = rows.length ? Math.min(...rows.map((x) => x.depth)) : 0;
    const sbCount = procs.filter(inSandbox).filter((p) => !PLUMB({ name: p.cmd.split(" ")[0], cmd: p.cmd })).length;
    $("#ps-meta").textContent = `${procs.length} processes · ${sbCount} sandboxed · updated ${clock(r.t || Date.now() / 1000)}`;
    $("#ps").innerHTML = rows.length ? `<table class="ps-table"><thead><tr><th>PID</th><th>CPU</th><th>Memory</th><th>Running</th><th>Command</th></tr></thead><tbody>${rows.map(({ p, depth, sb }) => `
      <tr class="${sb ? "sb" : "int"} ${p.exec ? "has-run" : ""}" ${p.exec ? `data-run="${esc(p.exec)}" title="Open this run's graph"` : ""}>
        <td class="mono">${p.pid}</td><td class="mono">${p.cpu.toFixed(1)}%<span class="cpu-bar"><i style="width:${Math.min(100, p.cpu)}%"></i></span></td>
        <td class="mono">${esc(fmtBytes(p.rss))}</td><td class="mono">${esc(fmtDur(p.elapsed))}</td>
        <td class="cmdcell"><span style="padding-left:${(depth - minDepth) * 16}px">${depth > minDepth ? '<span class="tree">└─</span>' : ""}<span class="gl">${esc(glyphFor(base(p.cmd.split(" ")[0])))}</span>${esc(p.cmd.slice(0, 300))}</span></td></tr>`).join("")}</tbody></table>`
      : emptyArt(P.psScope === "sandbox" ? "Nothing is running in the sandbox right now" : "No processes");
    $$("#ps [data-run]").forEach((tr) => (tr.onclick = () => openRun(tr.dataset.run)));
  }

  // ------------------------------------------------------------ graph model
  function buildModel(run) {
    const procs = run.processes.filter((p) => P.plumbing || !PLUMB(p));
    const byPid = new Map(procs.map((p) => [p.pid, p]));
    const nodes = [], edges = [];
    const mk = (n) => { n.children = []; nodes.push(n); return n; };
    const req = mk({ id: "req", kind: "meta", label: "AI request", sub: run.ws ? `workspace ${shortId(run.ws)}` : "sandbox", glyph: "✦" });
    const worker = mk({ id: "worker", kind: "meta", label: "code_worker", sub: "internet sandbox", glyph: "▤" });
    const sandbox = mk({ id: "bwrap", kind: "meta", label: "bubblewrap", sub: "isolated namespace", glyph: "◎" });
    req.children.push(worker); worker.children.push(sandbox);
    edges.push([req, worker, "meta"], [worker, sandbox, "meta"]);
    const pnode = new Map();
    procs.forEach((p) => pnode.set(p.pid, mk({ id: `p${p.pid}`, kind: "proc", p, label: p.pid === run.rootPid ? "command shell" : p.name, sub: p.pid === run.rootPid ? (run.command || "").slice(0, 46) : argsOf(p).slice(0, 46), glyph: glyphFor(p.name) })));
    procs.forEach((p) => {
      const n = pnode.get(p.pid), parent = byPid.get(p.ppid) ? pnode.get(p.ppid) : sandbox;
      parent.children.push(n); edges.push([parent, n, "proc"]);
      const sats = [];
      const nets = new Map();
      p.net.forEach((c) => { const k = c.domain || c.ip; const o = nets.get(k) || { ...c, ports: new Set(), n: 0 }; o.ports.add(c.port); o.n += c.count || 1; nets.set(k, o); });
      [...nets.values()].slice(0, 8).forEach((c) => sats.push({ id: `n${p.pid}${c.ip}`, kind: c.blocked ? "alert" : "net", label: c.domain || c.ip, sub: `${c.domain ? c.ip + " · " : ""}:${[...c.ports].join(",")}${c.via === "proxy" ? " · via proxy" : ""}${c.n > 1 ? ` · ×${c.n}` : ""}`, glyph: "◍", data: c }));
      if (nets.size > 8) sats.push({ id: `n${p.pid}more`, kind: "net", label: `+${nets.size - 8} more`, sub: "destinations", glyph: "◍" });
      p.files.slice(0, 6).forEach((f, i) => sats.push({ id: `f${p.pid}${i}`, kind: f.delivered ? "deliver" : "file", label: base(f.path), sub: f.delivered ? "delivered to the chat" : "written", glyph: f.delivered ? "⇪" : "▤", data: f }));
      if (p.files.length > 6) sats.push({ id: `f${p.pid}more`, kind: "file", label: `+${p.files.length - 6} more files`, sub: "", glyph: "▤" });
      const seen = new Set();
      p.alerts.forEach((a, i) => { if (seen.has(a.rule) || seen.size >= 4) return; seen.add(a.rule); sats.push({ id: `a${p.pid}${i}`, kind: "alert", label: a.rule, sub: a.msg.slice(0, 50), glyph: "⚠", data: a }); });
      sats.forEach((s) => { const sn = mk(s); n.children.push(sn); edges.push([n, sn, s.kind]); });
    });
    return { root: req, nodes, edges };
  }

  // tidy left-to-right tree layout
  function layout(model) {
    const COL = 215, ROW = 54;
    let y = 0;
    const place = (n, depth) => {
      n.x = depth * COL;
      if (!n.children.length) { n.y = y; y += n.kind === "proc" || n.kind === "meta" ? ROW : ROW * 0.82; return; }
      n.children.forEach((c) => place(c, depth + 1));
      n.y = (n.children[0].y + n.children[n.children.length - 1].y) / 2;
    };
    place(model.root, 0);
    return { w: Math.max(...model.nodes.map((n) => n.x)) + 240, h: Math.max(ROW, y) };
  }

  const KIND = {
    meta: { c: "var(--ink-3)", r: 15 }, proc: { c: "var(--air)", r: 17 }, net: { c: "var(--signal)", r: 12 },
    file: { c: "var(--warn)", r: 11 }, deliver: { c: "var(--ok)", r: 12 }, alert: { c: "var(--bad)", r: 12 },
  };

  function renderGraph(run, keepView) {
    const el = $("#graph"), model = buildModel(run), size = layout(model);
    const W = el.clientWidth || 900, H = el.clientHeight || 520;
    const edgeSvg = model.edges.map(([a, b, kind]) => {
      const x1 = a.x + 20, y1 = a.y, x2 = b.x - 18, y2 = b.y, mx = (x1 + x2) / 2;
      const live = b.kind === "proc" && b.p && !b.p.end;
      return `<path class="edge e-${kind} ${live || kind === "net" ? "flow" : ""}" d="M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}"/>`;
    }).join("");
    const nodeSvg = model.nodes.map((n, i) => {
      const k = KIND[n.kind] || KIND.proc;
      let ring = "";
      if (n.kind === "proc") {
        const st = statusOf(n.p);
        const alerts = n.p.alerts.length;
        ring = `<circle r="${k.r + 5}" class="ring" stroke="${alerts ? "var(--bad)" : STATUS_COLOR[st]}" ${st === "run" ? 'stroke-dasharray="4 4"' : ""}/>`;
        if (n.p.hashTier === "rare" || n.p.hashTier === "uncommon") ring += `<g transform="translate(${-k.r + 2},${k.r - 2})"><title>${n.p.hashTier} program</title><circle r="7" fill="${TIER_COLOR[n.p.hashTier]}"/><text class="badge" dy="3">${n.p.hashTier === "rare" ? "R" : "U"}</text></g>`;
        if (n.p.exit != null && n.p.exit !== 0 || n.p.signal) ring += `<g transform="translate(${k.r - 2},${-k.r + 2})"><circle r="7" fill="${STATUS_COLOR[st]}"/><text class="badge" dy="3">${n.p.signal ? "!" : n.p.exit}</text></g>`;
      }
      return `<g class="node n-${n.kind} ${n.kind === "proc" && !n.p.end ? "running" : ""}" data-id="${esc(n.id)}" transform="translate(${n.x},${n.y})" style="animation-delay:${Math.min(i * 18, 900)}ms">
        ${ring}<circle r="${k.r}" class="core" fill="${k.c}"/><text class="glyph" dy="4">${esc(n.glyph)}</text>
        <text class="lbl" x="${k.r + 10}" dy="-2">${esc(n.label.length > 30 ? n.label.slice(0, 29) + "…" : n.label)}</text>
        <text class="sub" x="${k.r + 10}" dy="13">${esc((n.sub || "").length > 40 ? n.sub.slice(0, 39) + "…" : n.sub || "")}</text></g>`;
    }).join("");
    el.innerHTML = `<svg class="gsvg" width="100%" height="100%"><defs>
        <radialGradient id="gglow"><stop offset="0" stop-color="var(--air)" stop-opacity=".35"/><stop offset="1" stop-color="var(--air)" stop-opacity="0"/></radialGradient></defs>
      <g class="viewport">${edgeSvg}${nodeSvg}</g></svg>`;
    const vp = $(".viewport", el), svg = $("svg", el);
    const fit = () => {
      const s = Math.min(1.25, Math.max(0.25, Math.min((W - 40) / size.w, (H - 40) / size.h)));
      P.view = { s, x: 30, y: (H - size.h * s) / 2 + 10 };
      apply();
    };
    const apply = () => vp.setAttribute("transform", `translate(${P.view.x},${P.view.y}) scale(${P.view.s})`);
    if (!keepView || !P.view) fit(); else apply();
    $("#g-fit").onclick = fit;
    // pan + zoom
    let drag = null;
    svg.addEventListener("pointerdown", (e) => { if (e.target.closest(".node")) return; drag = { x: e.clientX, y: e.clientY, vx: P.view.x, vy: P.view.y }; svg.setPointerCapture(e.pointerId); svg.classList.add("grabbing"); });
    svg.addEventListener("pointermove", (e) => { if (!drag) return; P.view.x = drag.vx + e.clientX - drag.x; P.view.y = drag.vy + e.clientY - drag.y; apply(); });
    svg.addEventListener("pointerup", () => { drag = null; svg.classList.remove("grabbing"); });
    svg.addEventListener("wheel", (e) => {
      e.preventDefault();
      const r = svg.getBoundingClientRect(), mx = e.clientX - r.left, my = e.clientY - r.top;
      const ns = Math.min(3, Math.max(0.15, P.view.s * (e.deltaY < 0 ? 1.12 : 1 / 1.12)));
      P.view.x = mx - ((mx - P.view.x) * ns) / P.view.s; P.view.y = my - ((my - P.view.y) * ns) / P.view.s; P.view.s = ns; apply();
    }, { passive: false });
    const byId = new Map(model.nodes.map((n) => [n.id, n]));
    $$(".node", el).forEach((g) => {
      const n = byId.get(g.dataset.id);
      g.addEventListener("mousemove", (e) => showTip(nodeTip(n), e.clientX, e.clientY));
      g.addEventListener("mouseleave", hideTip);
      g.addEventListener("click", () => { hideTip(); nodeDetail(n, run); });
      // highlight the path from the root to this node on hover
      g.addEventListener("mouseenter", () => el.classList.add("focus") || markPath(n, model, el, true));
      g.addEventListener("mouseleave", () => { el.classList.remove("focus"); markPath(n, model, el, false); });
    });
  }
  function markPath(n, model, el, on) {
    const parent = new Map(); model.edges.forEach(([a, b]) => parent.set(b.id, a));
    const ids = new Set([n.id]); for (let q = parent.get(n.id); q; q = parent.get(q.id)) ids.add(q.id);
    (n.children || []).forEach((c) => ids.add(c.id));
    $$(".node", el).forEach((g) => g.classList.toggle("hl", on && ids.has(g.dataset.id)));
  }
  function nodeTip(n) {
    if (n.kind === "proc") {
      const p = n.p, st = statusOf(p);
      return `<b>${esc(p.name)}</b> <span class="muted">pid ${p.pid}</span><div class="mono small" style="max-width:300px;overflow-wrap:anywhere">${esc(p.cmd.slice(0, 220))}</div>
        <div class="row"><span>Status</span><b style="color:${STATUS_COLOR[st]}">${p.signal ? `signal ${p.signal}` : p.exit == null ? (p.end ? "ended" : "running") : `exit ${p.exit}`}</b></div>
        <div class="row"><span>Ran for</span><b>${esc(fmtSpan((p.end || Date.now() / 1000) - p.start))}</b></div>
        <div class="row"><span>Network · files · alerts</span><b>${p.net.length} · ${p.files.length} · ${p.alerts.length}</b></div>
        ${p.hashTier ? `<div class="row"><span>Program hash</span><b style="color:${TIER_COLOR[p.hashTier]}">${p.hashTier}</b></div>` : ""}`;
    }
    return `<b>${esc(n.label)}</b><div class="muted">${esc(n.sub || "")}</div>`;
  }
  function nodeDetail(n, run) {
    if (n.kind !== "proc") {
      if (n.data?.path) return openDrawer(`<h3>${esc(base(n.data.path))}</h3><div class="mono small muted" style="overflow-wrap:anywhere">${esc(n.data.path)}</div><p>${n.kind === "deliver" ? "Written into the run's output folder: LibreChat delivers it to the chat." : "Written by the process during this run."} ${esc(ago(n.data.t))}.</p>`);
      if (n.data?.ip) return openDrawer(`<h3>${esc(n.data.domain || n.data.ip)}</h3><div class="kv"><div><span>IP</span><b class="mono">${esc(n.data.ip)}</b></div><div><span>Ports</span><b>${esc([...(n.data.ports || [n.data.port])].join(", "))}</b></div><div><span>Route</span><b>${n.data.via === "proxy" ? "sandbox proxy" : "direct"}</b></div></div><p class="muted">${n.data.via === "proxy" ? "Sandboxed programs reach the internet only through the worker's proxy; this connection was matched to the process that used the proxy just before it." : ""}</p>`);
      if (n.data?.rule) return openDrawer(`<h3 class="st-flag">${esc(n.data.rule)}</h3><div class="tt mono small">${esc(n.data.pri)} · ${esc(clock(n.data.t))}</div><div class="logbox" style="margin-top:12px">${esc(n.data.msg)}</div>`);
      return;
    }
    const p = n.p, st = statusOf(p);
    openDrawer(`<div style="display:flex;gap:12px;align-items:center"><div class="big-glyph">${esc(glyphFor(p.name))}</div><div><h3>${esc(p.name)}</h3><div class="muted small">pid ${p.pid} · parent ${p.ppid} · uid ${esc(p.user ?? "?")}</div></div></div>
      <div class="logbox" style="margin:12px 0">${esc(p.cmd)}</div>
      <div class="kv"><div><span>Status</span><b style="color:${STATUS_COLOR[st]}">${p.signal ? `signal ${p.signal}` : p.exit == null ? (p.end ? "ended" : "running") : `exit ${p.exit}`}</b></div>
        <div><span>Started</span><b>${esc(clock(p.start))}</b></div><div><span>Ran for</span><b>${esc(fmtSpan((p.end || Date.now() / 1000) - p.start))}</b></div></div>
      <div class="mono small muted" style="overflow-wrap:anywhere">exe ${esc(p.exe || "?")}<br>cwd ${esc(p.cwd || "?")}</div>
      <h2 class="sub-h">Hashes <span class="muted small">SHA-256</span></h2><div id="proc-hashes">${emptyArt("Loading…")}</div>
      ${p.net.length ? `<h2 class="sub-h">Network</h2><table class="files">${p.net.map((c) => `<tr><td>${esc(c.domain || c.ip)}</td><td class="r">${esc(c.ip)}:${esc(c.port)}</td><td class="r">${c.via === "proxy" ? "via proxy" : esc(c.res || "")}${c.count > 1 ? ` ×${c.count}` : ""}</td></tr>`).join("")}</table>` : ""}
      ${p.files.length ? `<h2 class="sub-h">Files written</h2><table class="files">${p.files.map((f) => `<tr><td>${esc(f.path.replace(/^\/home\/librechat-code\/conversations\/[^/]+\/[a-f0-9]{64}\//, "./"))}</td><td class="r">${f.delivered ? "→ chat" : ""}</td></tr>`).join("")}</table>` : ""}
      ${p.alerts.length ? `<h2 class="sub-h">Alerts</h2><ol class="timeline">${p.alerts.map((a) => `<li><div class="tt">${esc(clock(a.t))} · ${esc(a.pri)}</div><b>${esc(a.rule)}</b><div class="td">${esc(a.msg)}</div></li>`).join("")}</ol>` : ""}`);
    loadProcHashes(run.id, p.pid, p.start, 0);
  }

  // ------------------------------------------------------------ hashes
  const TIER_COLOR = { common: "var(--ok)", uncommon: "var(--warn)", rare: "var(--sealed)" };
  const ROLE = { exe: "Program", script: "Script", file: "File written" };
  const ORIGIN = { image: "part of the sandbox image", workspace: "in the workspace", "worker-temp": "in the worker's temp space" };
  const tierBadge = (v) => v ? `<span class="prev prev-${v.tier}">${v.tier}</span>${v.new ? '<span class="prev prev-new">new today</span>' : ""}` : "";
  const plural = (n, w) => `${fmtNum(n)} ${w}${n === 1 ? "" : "s"}`;
  const seenLine = (v) => `seen ${fmtNum(v.seen)}× in ${plural(v.runs, "run")} · ${plural(v.workspaces, "workspace")} · first ${esc(ago(v.first))}`;
  const copyBtn = (sha) => `<button class="copy" data-copy="${esc(sha)}" title="Copy the full hash">copy</button>`;
  function wireCopy(root) {
    $$("[data-copy]", root).forEach((b) => (b.onclick = async (e) => {
      e.stopPropagation();
      try { await navigator.clipboard.writeText(b.dataset.copy); b.textContent = "copied"; }
      catch {
        const h = b.previousElementSibling;
        if (h) { const r = document.createRange(); r.selectNodeContents(h); const sel = getSelection(); sel.removeAllRanges(); sel.addRange(r); }
        b.textContent = "selected · press Ctrl+C";
      }
      setTimeout(() => (b.textContent = "copy"), 2000);
    }));
  }
  async function loadProcHashes(eid, pid, start, attempt) {
    clearTimeout(P.hashTimer);
    let r;
    try { r = await api(`/api/process-hashes?id=${encodeURIComponent(eid)}&pid=${pid}`); }
    catch (e) { const el = $("#proc-hashes"); if (el) el.innerHTML = `<p class="muted small">${esc(e.message)}</p>`; return; }
    const el = $("#proc-hashes"); if (!el) return;
    const hs = r.hashes || [];
    el.innerHTML = hs.length ? `<table class="files">${hs.map((h) => {
      const v = h.prevalence;
      const where = h.resolved && h.resolved !== h.path ? `${h.path} → ${h.resolved}` : h.path;
      const late = h.late ? ` · hashed ${esc(fmtDur(h.t - start))} after the process started, so the file may have changed` : "";
      const body = h.pending ? `<span class="prev prev-pending">hashing…</span>`
        : h.error ? `<span class="muted small">Not hashed: ${esc(h.error)}</span>`
        : `<span class="hash">${esc(h.sha256)}</span>${copyBtn(h.sha256)}
           <div class="hmeta">${tierBadge(v)} ${v ? seenLine(v) : ""}</div>
           <div class="hmeta">${esc(fmtBytes(h.size))} · ${esc(ORIGIN[h.origin] || h.origin)}${late}</div>`;
      return `<tr class="hash-row"><td><div class="hrole">${esc(ROLE[h.role] || h.role)}</div><div class="hpath">${esc(where)}</div><div style="margin-top:4px">${body}</div></td></tr>`;
    }).join("")}</table>`
      : `<p class="muted small">No hashes for this process: Falco reported no program path for it (a fork that never started a new program).</p>`;
    wireCopy(el);
    if (hs.some((h) => h.pending) && attempt < 20 && !$("#drawer").hidden) P.hashTimer = setTimeout(() => loadProcHashes(eid, pid, start, attempt + 1), 1500);
  }

  async function openHash(sha) {
    let v;
    try { v = await api(`/api/hash?sha=${encodeURIComponent(sha)}`); } catch (e) { return toast("Unknown hash", e.message, "bad"); }
    openDrawer(`<h3>${esc(v.names[0] || "File")} ${tierBadge(v)}</h3>
      <div style="margin:10px 0"><span class="hash">${esc(v.sha256)}</span>${copyBtn(v.sha256)}</div>
      <div class="kv"><div><span>Seen</span><b>${fmtNum(v.seen)}×</b></div><div><span>Runs</span><b>${fmtNum(v.runs)}</b></div><div><span>Workspaces</span><b>${fmtNum(v.workspaces)}</b></div>
        <div><span>First seen</span><b>${esc(dayTime(v.first))}</b></div><div><span>Last seen</span><b>${esc(ago(v.last))}</b></div><div><span>Size</span><b>${esc(fmtBytes(v.size))}</b></div></div>
      <p class="muted small">${esc((v.roles || []).map((x) => ROLE[x] || x).join(", "))} · ${esc(ORIGIN[v.origin] || v.origin)}</p>
      <h2 class="sub-h">Paths</h2><table class="files">${v.paths.map((x) => `<tr><td>${esc(x)}</td></tr>`).join("")}</table>
      <h2 class="sub-h">Process names</h2><p class="mono small">${esc(v.names.join(", ") || "?")}</p>
      ${v.lastRun ? `<div class="drawer-actions"><button class="btn" id="hash-run">Open the latest run</button></div>` : ""}`);
    wireCopy($("#drawer-body"));
    const b = $("#hash-run");
    if (b) b.onclick = () => { closeDrawer(); openRun(v.lastRun); };
  }
  window.openHash = openHash;

  async function fetchHashes() {
    let r;
    try { r = await api(`/api/hashes?scope=${P.hashScope}`); } catch { return; }
    const k = $("#hash-kpis");
    if (!k.children.length) k.innerHTML = kpi("h-total", "Unique hashes", glyph.vault, "air", "") + kpi("h-common", "Common", glyph.shield, "ok", "")
      + kpi("h-uncommon", "Uncommon", glyph.eye, "warn", "") + kpi("h-rare", "Rare", glyph.bolt, "sealed", "");
    const th = r.thresholds;
    setKpi("h-total", r.total, r.pending ? `${fmtNum(r.pending)} waiting to be hashed` : "all hashed locally");
    setKpi("h-common", r.counts.common, `${th.commonRuns}+ runs or ${th.commonWorkspaces}+ workspaces · ${fmtNum(r.active24h.common)} active today`);
    setKpi("h-uncommon", r.counts.uncommon, `${th.rareRuns + 1}–${th.commonRuns - 1} runs · ${fmtNum(r.active24h.uncommon)} active today`);
    setKpi("h-rare", r.counts.rare, `${th.rareRuns === 1 ? "1 run" : `1–${th.rareRuns} runs`} · ${fmtNum(r.new24h)} new today`);
    const tot = Math.max(1, r.total), bar = $("#hash-bar");
    bar.setAttribute("aria-label", `common ${r.counts.common}, uncommon ${r.counts.uncommon}, rare ${r.counts.rare}`);
    bar.innerHTML = ["common", "uncommon", "rare"].filter((t) => r.counts[t]).map((t) => `<i style="flex:${r.counts[t] / tot};background:${TIER_COLOR[t]}" title="${t}: ${r.counts[t]}"></i>`).join("");
    $("#hash-meta").textContent = `${plural(r.total, "hash")}`.replace("hashs", "hashes");
    const row = (v, unusual) => `<tr data-sha="${esc(v.sha256)}"><td><b>${esc(v.names[0] || "?")}</b> ${unusual ? tierBadge(v) : ""}<div class="hpath">${esc(v.paths[0] || "")}</div></td>
      <td class="r">${esc(v.sha256.slice(0, 12))}…</td><td class="r">${plural(v.runs, "run")}<br>${fmtNum(v.workspaces)} ws</td><td class="r">${esc(unusual ? ago(v.last) : "since " + dayTime(v.first))}</td></tr>`;
    $("#hash-unusual").innerHTML = r.unusual.length ? r.unusual.map((v) => row(v, true)).join("") : `<tr><td>${emptyArt("Nothing uncommon yet")}</td></tr>`;
    $("#hash-common").innerHTML = r.common.length ? r.common.map((v) => row(v, false)).join("") : `<tr><td>${emptyArt(`Nothing has been seen in ${th.commonRuns} runs yet`)}</td></tr>`;
    $$("#hash-panel [data-sha]").forEach((tr) => (tr.onclick = () => openHash(tr.dataset.sha)));
  }

  // ------------------------------------------------------------ timeline (gantt)
  function renderGantt(run) {
    const procs = run.processes.filter((p) => P.plumbing || !PLUMB(p)).slice(0, 80);
    const t0 = run.start, t1 = Math.max(run.end || Date.now() / 1000, ...procs.map((p) => p.end || Date.now() / 1000)), span = Math.max(0.05, t1 - t0);
    $("#gantt").innerHTML = procs.length ? procs.map((p) => {
      const l = ((p.start - t0) / span) * 100, w = Math.max(0.6, (((p.end || Date.now() / 1000) - p.start) / span) * 100), st = statusOf(p);
      const marks = [...p.net.map((c) => ({ t: c.t, c: "var(--signal)" })), ...p.files.map((f) => ({ t: f.t, c: f.delivered ? "var(--ok)" : "var(--warn)" })), ...p.alerts.map((a) => ({ t: a.t, c: "var(--bad)" }))]
        .map((m) => `<i class="mark" style="left:${((m.t - t0) / span) * 100}%;background:${m.c}"></i>`).join("");
      return `<div class="g-row"><span class="g-name mono">${esc(p.name)} <span class="muted">${p.pid}</span></span><span class="g-track"><span class="g-bar ${st === "run" ? "live" : ""}" style="left:${l}%;width:${w}%;background:${STATUS_COLOR[st]}"></span>${marks}</span></div>`;
    }).join("") + `<div class="g-axis"><span>0</span><span>${esc(fmtSpan(span / 2))}</span><span>${esc(fmtSpan(span))}</span></div>` : emptyArt("No processes");
  }

  // ------------------------------------------------------------ open a run
  async function openRun(id, quiet) {
    const same = P.sel === id;
    P.sel = id;
    if (S.tab !== "processes") setTab("processes");
    $$("#runs .run").forEach((b) => b.classList.toggle("on", b.dataset.run === id));
    try {
      const run = await api(`/api/execution?id=${encodeURIComponent(id)}`);
      if (P.sel !== id) return;
      P.run = run;
      const st = run.running ? "running" : run.gone ? "ended" : run.signal ? `killed (signal ${run.signal})` : `exit ${run.exit}`;
      $("#graph-title").innerHTML = `Process graph <span class="muted small">· ${esc(clock(run.start))} · ${esc(st)}${run.ws ? ` · workspace ${esc(shortId(run.ws))}` : ""}</span>`;
      renderGraph(run, same && quiet);
      renderGantt(run);
      $("#run-cmd").innerHTML = `<div class="logbox">${esc(run.script || run.fullCommand || "(not captured)")}</div>
        ${run.script ? '<div class="muted small">Full script captured from the worker before it was deleted.</div>' : ""}`;
    } catch (e) { if (!quiet) toast("Could not load the run", e.message, "bad"); }
  }
  window.openRun = openRun;

  // ------------------------------------------------------------ wiring
  $("#run-q").addEventListener("input", renderRuns);
  $("#run-follow").onclick = (e) => { P.follow = !P.follow; e.target.classList.toggle("on", P.follow); };
  $("#g-plumb").onclick = (e) => { P.plumbing = !P.plumbing; e.target.classList.toggle("on", P.plumbing); if (P.run) { renderGraph(P.run); renderGantt(P.run); } };
  $$("#hash-scope [data-hs]").forEach((c) => (c.onclick = () => { P.hashScope = c.dataset.hs; $$("#hash-scope [data-hs]").forEach((x) => x.classList.toggle("on", x === c)); fetchHashes(); }));
  $$("#ps-filter [data-ps]").forEach((c) => (c.onclick = () => { P.psScope = c.dataset.ps; $$("#ps-filter [data-ps]").forEach((x) => x.classList.toggle("on", x === c)); fetchTop(); }));

  window.renderProcesses = () => {
    const t = Date.now();
    if (t - P.lastFetch > 2500) { P.lastFetch = t; fetchRuns(); }
    if (t - P.lastTop > 1800) { P.lastTop = t; fetchTop(); }
    if (t - P.lastHash > 8000) { P.lastHash = t; fetchHashes(); }
  };
  setInterval(() => { if (S.tab === "processes" && !document.hidden) window.renderProcesses(); }, 2000);
})();
