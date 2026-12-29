/* Sandbox Console client. Plain JS, no libraries; every graphic is drawn here. */
"use strict";

// ------------------------------------------------------------------ helpers
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
const now = () => Date.now() / 1000;
const css = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
function fmtBytes(b) {
  if (!b) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
  while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return `${b >= 100 || i === 0 ? Math.round(b) : b.toFixed(1)} ${u[i]}`;
}
const fmtNum = (n) => Math.round(n || 0).toLocaleString();
function fmtDur(s) {
  s = Math.max(0, Math.round(s));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60 ? String(s % 60).padStart(2, "0") + "s" : ""}`.trim();
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
}
const ago = (t) => (t ? `${fmtDur(now() - t)} ago` : "never");
const shortId = (id) => `${id.slice(0, 6)}·${id.slice(-4)}`;
const hueOf = (id) => parseInt(id.slice(0, 6), 16) % 360;
const isoT = (s) => Date.parse(s) / 1000;
const clock = (t) => new Date(t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const dayTime = (t) => new Date(t * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });

const PRI = {
  Emergency: "crit", Alert: "crit", Critical: "crit", Error: "err", Warning: "warn", Notice: "note", Informational: "info", Debug: "info",
};
const PRI_GROUPS = [
  { key: "crit", label: "Critical +", color: () => css("--bad"), pri: ["Emergency", "Alert", "Critical"] },
  { key: "err", label: "Error", color: () => css("--sealed"), pri: ["Error"] },
  { key: "warn", label: "Warning", color: () => css("--warn"), pri: ["Warning"] },
  { key: "note", label: "Notice", color: () => css("--air"), pri: ["Notice"] },
  { key: "info", label: "Info", color: () => css("--off"), pri: ["Informational", "Debug"] },
];
const priColor = (p) => PRI_GROUPS.find((g) => g.pri.includes(p))?.color() || css("--off");
const priRank = (p) => ["Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Informational", "Debug"].indexOf(p);

function identicon(id, size = 32) {
  const h = hueOf(id), cells = [];
  for (let y = 0; y < 5; y++) for (let x = 0; x < 3; x++) {
    const on = parseInt(id[(y * 3 + x + 6) % 64], 16) % 2 === 0;
    if (!on) continue;
    const light = 52 + (parseInt(id[(y * 3 + x + 20) % 64], 16) % 4) * 6;
    const fill = `hsl(${h} 80% ${light}%)`;
    cells.push(`<rect x="${x}" y="${y}" width="1" height="1" fill="${fill}"/>`);
    if (x < 2) cells.push(`<rect x="${4 - x}" y="${y}" width="1" height="1" fill="${fill}"/>`);
  }
  return `<svg viewBox="0 0 5 5" width="${size}" height="${size}" shape-rendering="crispEdges"><rect width="5" height="5" fill="hsl(${h} 45% 14%)"/>${cells.join("")}</svg>`;
}

async function api(path, opts = {}) {
  const r = await fetch(path, { credentials: "same-origin", ...opts, headers: { "X-Console": "1", "Content-Type": "application/json", ...(opts.headers || {}) } });
  if (r.status === 401) { location.href = "/login"; throw new Error("signed out"); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || j.detail || `HTTP ${r.status}`);
  return j;
}

function toast(title, body = "", tone = "air", ms = 4200) {
  const el = document.createElement("div");
  el.className = "toast";
  el.style.setProperty("--tc", `var(--${tone})`);
  el.innerHTML = `<b>${esc(title)}</b>${body ? `<span class="muted">${esc(body)}</span>` : ""}`;
  $("#toasts").append(el);
  setTimeout(() => { el.classList.add("out"); setTimeout(() => el.remove(), 400); }, ms);
}

const tip = $("#tooltip");
function showTip(html, x, y) {
  tip.innerHTML = html; tip.hidden = false;
  const r = tip.getBoundingClientRect();
  tip.style.left = `${Math.min(innerWidth - r.width - 8, x + 14)}px`;
  tip.style.top = `${Math.max(8, y - r.height - 10)}px`;
}
const hideTip = () => (tip.hidden = true);

function countUp(el, to, fmt = fmtNum, dur = 900) {
  const from = Number(el.dataset.v || 0);
  el.dataset.v = to;
  if (reduced || from === to) { el.textContent = fmt(to); return; }
  const t0 = performance.now();
  const step = (t) => {
    const k = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - k, 3);
    el.textContent = fmt(from + (to - from) * e);
    if (k < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

const glyph = {
  pods: '<svg class="glyph" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2l9 5v10l-9 5-9-5V7z"/><path d="M12 12l9-5M12 12v10M12 12L3 7"/></svg>',
  bolt: '<svg class="glyph" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M13 2L4 14h7l-1 8 9-12h-7z"/></svg>',
  shield: '<svg class="glyph" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5z"/><path d="M9 12l2 2 4-4"/></svg>',
  dns: '<svg class="glyph" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/></svg>',
  vault: '<svg class="glyph" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="12" cy="12" r="4"/><path d="M12 8v1M12 15v1M8 12h1M15 12h1"/></svg>',
  streak: '<svg class="glyph" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2c1 4 5 5 5 10a5 5 0 01-10 0c0-2 1-3 2-4 0 2 1 3 2 3 0-4-1-6 1-9z"/></svg>',
  eye: '<svg class="glyph" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z"/><circle cx="12" cy="12" r="3"/></svg>',
};
const emptyArt = (msg) => `<div class="empty"><svg viewBox="0 0 48 48" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="24" cy="24" r="18" stroke-dasharray="4 4"/><path d="M17 25l5 5 10-11" stroke="var(--ok)" stroke-width="2.5"/></svg>${esc(msg)}</div>`;

// ------------------------------------------------------------------ state
const S = {
  data: null, tab: "overview", feed: [], feedScope: "sandbox", feedMinWarn: false, feedPaused: false,
  wsFilter: "all", seq: 0, prev: {}, drawer: null, logTimer: null,
};
const SANDBOX = new Set(["code_worker", "bridge_api", "bridge_service_worker", "bridge_egress_gateway", "code_mcp", "code_pair_broker", "code_dns",
  "code_dns_lists", "clamav", "clamav_scan", "clamav_update", "workspace_reaper", "edr_responder", "sandbox_console", "sandbox_console_gate"]);
const inScope = (e, scope = S.feedScope) => scope === "all" || SANDBOX.has(e.container) || priRank(e.pri) <= 2;

// ------------------------------------------------------------------ theme, clock, tabs
try { const t = localStorage.getItem("sc-theme"); if (t) document.documentElement.dataset.theme = t; } catch {}
$("#theme").onclick = () => {
  const t = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem("sc-theme", t); } catch {}
  if (S.data) renderAll();
};
$("#logout").onclick = async () => { await fetch("/api/logout", { method: "POST" }); location.href = "/login"; };
setInterval(() => ($("#clock").textContent = new Date().toLocaleTimeString()), 1000);

const TABS = ["overview", "workspaces", "processes", "falco", "clamav", "network", "services", "rules"];
function setTab(t, push = true) {
  if (!TABS.includes(t)) t = "overview";
  S.tab = t;
  $$(".tabs button").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.tab === t)));
  $$("section.tab").forEach((s) => (s.hidden = s.dataset.tab !== t));
  if (push && location.hash !== `#${t}`) history.replaceState(null, "", `#${t}`);
  document.body.classList.add("anim");                 // entrance animations only right after a tab switch
  clearTimeout(S.animT); S.animT = setTimeout(() => document.body.classList.remove("anim"), 1200);
  if (S.data) renderAll();
  if (t === "rules" && window.loadRules) window.loadRules();
  requestAnimationFrame(() => { core.resize(); radar.resize(); });
}
$$(".tabs button").forEach((b) => (b.onclick = () => setTab(b.dataset.tab)));
addEventListener("hashchange", () => setTab(location.hash.slice(1), false));
addEventListener("keydown", (e) => {
  if (e.target.closest("input, textarea") || e.metaKey || e.ctrlKey || e.altKey) return;
  if (e.key >= "1" && e.key <= "8") setTab(TABS[Number(e.key) - 1]);
  if (e.key === "Escape") closeDrawer();
});

// ------------------------------------------------------------------ starfield (ambient)
const starfield = (() => {
  const c = $("#starfield"), x = c.getContext("2d");
  let stars = [], w = 0, h = 0;
  function resize() {
    const d = devicePixelRatio || 1; w = innerWidth; h = innerHeight;
    c.width = w * d; c.height = h * d; x.setTransform(d, 0, 0, d, 0, 0);
    stars = Array.from({ length: Math.round((w * h) / 9000) }, () => ({ x: Math.random() * w, y: Math.random() * h, z: Math.random() * 0.8 + 0.2, p: Math.random() * 6.28 }));
  }
  function frame(t) {
    x.clearRect(0, 0, w, h);
    const ink = css("--ink-3");
    for (const s of stars) {
      s.y -= s.z * 0.06; if (s.y < 0) s.y = h;
      x.globalAlpha = (0.25 + 0.35 * Math.sin(t / 1400 + s.p)) * s.z;
      x.fillStyle = ink; x.fillRect(s.x, s.y, s.z * 1.6, s.z * 1.6);
    }
    x.globalAlpha = 1;
    if (!reduced) requestAnimationFrame(frame);
  }
  addEventListener("resize", resize); resize(); requestAnimationFrame(frame);
})();

// ------------------------------------------------------------------ containment core (canvas)
const LAYERS = [
  { key: "fw", name: "Egress firewall", detail: "Web ports only, no LAN, no UDP, country and network blocks, upload cap" },
  { key: "dns", name: "DNS filter", detail: "New domains, threat intel, upload sites, blocked services" },
  { key: "falco", name: "Falco", detail: "Kernel-level runtime detection on every syscall" },
  { key: "kill", name: "Kill switch", detail: "Stops the worker on a critical event or malware" },
  { key: "clam", name: "ClamAV", detail: "Scans every workspace; the bright arc is the time to the next scan" },
  { key: "reap", name: "Reaper", detail: "Wipes workspaces after 24 hours without use" },
];
const core = (() => {
  const c = $("#core"), x = c.getContext("2d");
  let w = 0, h = 0, cx = 0, cy = 0, R = 0;
  let status = {}, sats = [], parts = [], sparks = [], active = 0, scanFrac = 0, hover = null;
  function resize() {
    const d = devicePixelRatio || 1, r = c.getBoundingClientRect();
    if (!r.width) return;
    w = r.width; h = r.height; c.width = w * d; c.height = h * d; x.setTransform(d, 0, 0, d, 0, 0);
    cx = w / 2; cy = h / 2; R = Math.min(w, h) / 2 - 18;
  }
  const ringR = (i) => R * (1 - i * 0.095);
  const coreR = () => R * 0.26;
  function color(st) { return st === "ok" ? css("--air") : st === "warn" ? css("--warn") : st === "bad" ? css("--bad") : css("--off"); }
  function update(d) {
    status = d.status; active = d.active; scanFrac = d.scanFrac;
    const keep = new Map(sats.map((s) => [s.id, s]));
    sats = d.sats.map((s, i) => {
      const old = keep.get(s.id);
      return { ...s, a: old ? old.a : (parseInt(s.id.slice(0, 8), 16) / 0xffffffff) * 6.28, orbit: i % 3, speed: 0.0016 + (parseInt(s.id.slice(8, 10), 16) / 255) * 0.0022 };
    });
  }
  function threat(col, n = 1) {
    if (reduced || document.hidden) return;
    for (let i = 0; i < Math.min(n, 12); i++) {
      const a = Math.random() * 6.28, dist = Math.hypot(w, h) / 2 + 20;
      parts.push({ x: cx + Math.cos(a) * dist, y: cy + Math.sin(a) * dist, a, v: 2.4 + Math.random() * 1.6, col, delay: i * 90 });
    }
  }
  function burst(px, py, col) {
    for (let i = 0; i < 14; i++) { const a = Math.random() * 6.28, v = 0.6 + Math.random() * 2.2; sparks.push({ x: px, y: py, vx: Math.cos(a) * v, vy: Math.sin(a) * v, life: 1, col }); }
  }
  function frame(t) {
    if (!w) resize();
    x.clearRect(0, 0, w, h);
    const tt = reduced ? 0 : t;
    // rings
    LAYERS.forEach((L, i) => {
      const r = ringR(i), st = status[L.key] || "off", col = color(st), dir = i % 2 ? -1 : 1;
      x.lineWidth = 1; x.strokeStyle = css("--line"); x.beginPath(); x.arc(cx, cy, r, 0, 6.283); x.stroke();
      const segs = 3 + i, gap = 0.22, rot = st === "off" ? 0 : (tt / (9000 + i * 2600)) * dir * 6.283;
      x.save();
      x.lineWidth = hover?.ring === i ? 5 : 3; x.lineCap = "round"; x.strokeStyle = col;
      x.shadowColor = col; x.shadowBlur = st === "off" ? 0 : 12;
      x.globalAlpha = st === "bad" ? 0.55 + 0.45 * Math.abs(Math.sin(tt / 260)) : st === "off" ? 0.45 : 0.9;
      for (let s = 0; s < segs; s++) {
        const a0 = rot + (s / segs) * 6.283, a1 = a0 + 6.283 / segs - gap;
        x.beginPath(); x.arc(cx, cy, r, a0, a1); x.stroke();
      }
      if (L.key === "clam" && st !== "off") {           // time-to-next-scan arc
        x.lineWidth = 6; x.globalAlpha = 1; x.strokeStyle = css("--ok"); x.shadowColor = css("--ok"); x.shadowBlur = 16;
        x.beginPath(); x.arc(cx, cy, r, -1.571, -1.571 + scanFrac * 6.283); x.stroke();
      }
      x.restore();
      if (cx - R > 120) {                               // callout: label column on the left, leader to the ring
        const ly = cy - R * 0.62 + i * R * 0.25, dy = Math.max(-r + 2, Math.min(r - 2, ly - cy));
        const px = cx - Math.sqrt(r * r - dy * dy), lx = cx - R - 24;
        x.strokeStyle = hover?.ring === i ? col : css("--line-hi"); x.lineWidth = 1;
        x.beginPath(); x.moveTo(lx + 4, ly); x.lineTo(px - (R - r) * 0.2 - 8, ly); x.lineTo(px, cy + dy); x.stroke();
        x.fillStyle = col; x.beginPath(); x.arc(px, cy + dy, 2.5, 0, 6.283); x.fill();
        x.fillStyle = hover?.ring === i ? css("--ink") : css("--ink-2"); x.font = "600 10px " + css("--f-mono"); x.textAlign = "right";
        x.fillText(L.name.toUpperCase(), lx, ly + 3.5);
      }
    });
    // core orb
    const cr = coreR(), pulse = reduced ? 1 : 1 + 0.05 * Math.sin(tt / 700);
    const g = x.createRadialGradient(cx, cy, 2, cx, cy, cr * 1.4 * pulse);
    g.addColorStop(0, css("--air")); g.addColorStop(0.45, "rgba(63,208,238,.25)"); g.addColorStop(1, "rgba(63,208,238,0)");
    x.fillStyle = g; x.beginPath(); x.arc(cx, cy, cr * 1.4 * pulse, 0, 6.283); x.fill();
    x.fillStyle = css("--ink"); x.textAlign = "center";
    x.font = `700 ${Math.round(cr * 0.62)}px ${css("--f-display")}`; x.fillText(String(active), cx, cy + cr * 0.14);
    x.font = `600 ${Math.max(9, Math.round(cr * 0.16))}px ${css("--f-body")}`; x.fillStyle = css("--ink-2");
    x.fillText("ACTIVE WORKSPACES", cx, cy + cr * 0.46);
    // satellites (workspaces)
    const inner = ringR(LAYERS.length - 1);
    for (const s of sats) {
      if (!reduced) s.a += s.speed;
      const orr = cr * 1.15 + ((inner - cr * 1.15) * (s.orbit + 1)) / 4;
      s.px = cx + Math.cos(s.a) * orr; s.py = cy + Math.sin(s.a) * orr;
      const col = s.state === "flag" ? css("--bad") : s.state === "active" ? css("--ok") : s.state === "wiped" ? css("--off") : `hsl(${hueOf(s.id)} 75% 62%)`;
      x.save(); x.fillStyle = col; x.shadowColor = col; x.shadowBlur = s.state === "active" ? 14 : 5;
      x.beginPath(); x.arc(s.px, s.py, s.r + (hover?.sat === s.id ? 2 : 0), 0, 6.283); x.fill(); x.restore();
    }
    // incoming threats -> bounce off the outer shield
    const outer = ringR(0);
    parts = parts.filter((p) => {
      if (p.delay > 0) { p.delay -= 16; return true; }
      p.x -= Math.cos(p.a) * p.v; p.y -= Math.sin(p.a) * p.v;
      const d = Math.hypot(p.x - cx, p.y - cy);
      x.save(); x.strokeStyle = p.col; x.lineWidth = 2; x.shadowColor = p.col; x.shadowBlur = 10;
      x.beginPath(); x.moveTo(p.x, p.y); x.lineTo(p.x + Math.cos(p.a) * 16, p.y + Math.sin(p.a) * 16); x.stroke(); x.restore();
      if (d <= outer) { burst(p.x, p.y, p.col); return false; }
      return true;
    });
    sparks = sparks.filter((s) => {
      s.x += s.vx; s.y += s.vy; s.vx *= 0.94; s.vy *= 0.94; s.life -= 0.025;
      x.globalAlpha = Math.max(0, s.life); x.fillStyle = s.col; x.fillRect(s.x, s.y, 2, 2); x.globalAlpha = 1;
      return s.life > 0;
    });
    requestAnimationFrame(frame);
  }
  c.addEventListener("mousemove", (e) => {
    const r = c.getBoundingClientRect(), mx = e.clientX - r.left, my = e.clientY - r.top, d = Math.hypot(mx - cx, my - cy);
    hover = null;
    const sat = sats.find((s) => Math.hypot(mx - s.px, my - s.py) < s.r + 5);
    if (sat) {
      hover = { sat: sat.id };
      showTip(`<b>Workspace ${esc(shortId(sat.id))}</b><div class="muted">${esc(sat.label)}</div><div class="muted small">Click to open</div>`, e.clientX, e.clientY);
      c.style.cursor = "pointer"; return;
    }
    c.style.cursor = "crosshair";
    const i = LAYERS.findIndex((_, k) => Math.abs(d - ringR(k)) < 7);
    if (i >= 0) {
      hover = { ring: i };
      const L = LAYERS[i], st = status[L.key] || "off";
      const word = { ok: "Armed", warn: "Degraded", bad: "Down", off: "Offline" }[st];
      showTip(`<b>${esc(L.name)}</b> · <span style="color:${color(st)}">${word}</span><div class="muted">${esc(status[L.key + "Why"] || L.detail)}</div>`, e.clientX, e.clientY);
    } else hideTip();
  });
  c.addEventListener("mouseleave", () => { hover = null; hideTip(); });
  c.addEventListener("click", () => { if (hover?.sat) openWorkspace(hover.sat); });
  addEventListener("resize", resize);
  requestAnimationFrame(frame);
  return { update, threat, resize };
})();

// ------------------------------------------------------------------ radar (ClamAV)
const radar = (() => {
  const c = $("#radar"), x = c.getContext("2d");
  let w = 0, blips = [], last = 0, interval = 300;
  function resize() {
    const d = devicePixelRatio || 1, r = c.getBoundingClientRect();
    if (!r.width) return; w = r.width; c.width = w * d; c.height = w * d; x.setTransform(d, 0, 0, d, 0, 0);
  }
  function update(items, lastScan, iv) {
    last = lastScan || 0; interval = iv || 300;
    blips = items.filter((i) => !i.wiped).map((i) => ({ a: (parseInt(i.id.slice(0, 8), 16) / 0xffffffff) * 6.283, r: 0.25 + 0.7 * Math.min(1, Math.log10((i.size || 1) + 1) / 10), flag: i.quarantined, glow: 0 }));
  }
  function frame() {
    if (!w) resize();
    if (!w || S.tab !== "clamav") { requestAnimationFrame(frame); return; }
    const c0 = w / 2, R = w / 2 - 6;
    x.clearRect(0, 0, w, w);
    x.strokeStyle = css("--line"); x.lineWidth = 1;
    for (let k = 1; k <= 4; k++) { x.beginPath(); x.arc(c0, c0, (R * k) / 4, 0, 6.283); x.stroke(); }
    x.beginPath(); x.moveTo(c0 - R, c0); x.lineTo(c0 + R, c0); x.moveTo(c0, c0 - R); x.lineTo(c0, c0 + R); x.stroke();
    const frac = Math.min(1, (now() - last) / interval), ang = -1.571 + (reduced ? frac * 6.283 : ((performance.now() / 4000) % 1) * 6.283);
    const g = x.createConicGradient ? x.createConicGradient(ang - 1.2, c0, c0) : null;
    if (g) {
      g.addColorStop(0, "rgba(74,222,128,0)"); g.addColorStop(0.19, "rgba(74,222,128,.28)"); g.addColorStop(0.191, "rgba(74,222,128,0)");
      x.fillStyle = g; x.beginPath(); x.moveTo(c0, c0); x.arc(c0, c0, R, ang - 1.2, ang); x.closePath(); x.fill();
    }
    x.strokeStyle = css("--ok"); x.lineWidth = 2; x.beginPath(); x.moveTo(c0, c0); x.lineTo(c0 + Math.cos(ang) * R, c0 + Math.sin(ang) * R); x.stroke();
    for (const b of blips) {
      const da = ((ang - b.a) % 6.283 + 6.283) % 6.283;
      if (da < 0.08) b.glow = 1; b.glow *= 0.985;
      const col = b.flag ? css("--bad") : css("--ok");
      x.save(); x.globalAlpha = 0.35 + 0.65 * b.glow; x.fillStyle = col; x.shadowColor = col; x.shadowBlur = 12 * b.glow;
      x.beginPath(); x.arc(c0 + Math.cos(b.a) * b.r * R, c0 + Math.sin(b.a) * b.r * R, 3.5, 0, 6.283); x.fill(); x.restore();
    }
    // next-scan progress ring
    x.strokeStyle = css("--air"); x.lineWidth = 3; x.lineCap = "round";
    x.beginPath(); x.arc(c0, c0, R + 2, -1.571, -1.571 + frac * 6.283); x.stroke();
    requestAnimationFrame(frame);
  }
  addEventListener("resize", resize); requestAnimationFrame(frame);
  return { update, resize };
})();

// ------------------------------------------------------------------ derived state
function wsState(i) {
  if (i.releasing) return "releasing";
  if (i.quarantined) return "flag";
  if (i.wiped) return "wiped";
  if (i.wipeRequested) return "queued";
  const last = Math.max(i.lastUsed || 0, i.lastRun || 0);
  return now() - last < 600 ? "active" : "idle";
}
const STATE_WORD = { active: "Active", idle: "Idle", wiped: "Wiped · deleted at next worker start", flag: "Quarantined", releasing: "Releasing…", queued: "Wipe queued" };
const cmap = () => Object.fromEntries((S.data?.containers || []).map((c) => [c.name, c]));
function cState(c) {
  if (!c || !c.running) return "bad";
  if (c.health === "unhealthy") return "bad";
  if (c.health === "starting") return "warn";
  return "ok";
}
function layerStatus(d) {
  const C = cmap(), st = {};
  const run = (n) => C[n]?.running;
  st.fw = run("code_worker") ? "ok" : "off";
  st.fwWhy = run("code_worker") ? null : "The worker is stopped, so no session is running.";
  st.dns = cState(C.code_dns) === "ok" ? "ok" : "bad";
  st.falco = run("falco") ? (run("falcoctl") ? "ok" : "warn") : "bad";
  if (st.falco === "warn") st.falcoWhy = "Rule updates (falcoctl) are stopped.";
  st.kill = run("edr_responder") ? "ok" : "bad";
  const scanAge = now() - (d.clamav.lastScan || 0);
  const sigAge = d.clamav.lastUpdate ? now() - d.clamav.lastUpdate : null;
  st.clam = cState(C.clamav) !== "ok" || !run("clamav_scan") ? "bad" : scanAge > 900 || (sigAge && sigAge > 86400 * 2) ? "warn" : "ok";
  if (st.clam === "warn") st.clamWhy = scanAge > 900 ? `Last scan ${fmtDur(scanAge)} ago.` : `Signatures ${fmtDur(sigAge)} old.`;
  st.reap = run("workspace_reaper") ? "ok" : "warn";
  return st;
}
function incidents(d) {
  const kills = d.edr.filter((e) => e.stopped).map((e) => ({ t: isoT(e.time), what: `Kill switch: ${e.rule}` }));
  const det = d.clamav.detections.map((e) => ({ t: isoT(e.time), what: `ClamAV: ${e.signature}` }));
  return [...kills, ...det].sort((a, b) => b.t - a.t);
}

// ------------------------------------------------------------------ renderers
function renderAll() {
  const d = S.data; if (!d) return;
  renderAlert(d); renderCore(d);
  if (S.tab === "overview") renderOverview(d);
  if (S.tab === "workspaces") renderWorkspaces(d);
  if (S.tab === "falco") renderFalco(d);
  if (S.tab === "clamav") renderClam(d);
  if (S.tab === "network") renderNetwork(d);
  if (S.tab === "services") renderServices(d);
  if (S.tab === "processes" && window.renderProcesses) window.renderProcesses();
}

function renderAlert(d) {
  const inc = incidents(d).filter((i) => now() - i.t < 86400);
  const C = cmap(), bar = $("#alertbar");
  if (C.code_worker && !C.code_worker.running && d.edr[0] && now() - isoT(d.edr[0].time) < 3600) {
    bar.hidden = false;
    bar.innerHTML = `<b>Worker stopped by the kill switch</b><span class="muted">${esc(d.edr[0].rule)} · ${esc(ago(isoT(d.edr[0].time)))}. Check the event, then start the worker from Services. A workspace that was cut off is released on the Workspaces tab.</span>`;
  } else if (quarantinedNow(d).length) {
    const q = quarantinedNow(d), t = q[0].id === "template";
    bar.hidden = false;
    bar.innerHTML = `<b>${q.length} workspace${q.length > 1 ? "s" : ""} quarantined</b><span class="muted">${t ? "The shared template" : esc(shortId(q[0].id))}: ${esc(q[0].quarantine?.reason || "")}. Its commands fail with error 409 until it is released.</span> <button class="chip" id="q-open">${q[0].releasing ? "Releasing…" : "Open"}</button>`;
    $("#q-open").onclick = () => (t ? openTemplate() : openWorkspace(q[0].id));
  } else if (inc.length) {
    bar.hidden = false;
    bar.innerHTML = `<b>${inc.length} incident${inc.length > 1 ? "s" : ""} contained in the last 24 hours</b><span class="muted">${esc(inc[0].what)} · ${esc(ago(inc[0].t))}</span>`;
  } else bar.hidden = true;
}

function renderCore(d) {
  const st = layerStatus(d), items = d.workspaces.items;
  const vals = LAYERS.map((L) => st[L.key]);
  const verdict = $("#core-verdict");
  const recent = incidents(d).some((i) => now() - i.t < 86400);
  const v = vals.includes("bad") ? ["bad", "BREACH RISK"] : recent ? ["warn", "INCIDENT · 24H"] : vals.includes("warn") ? ["warn", "DEGRADED"] : ["ok", "SEALED"];
  verdict.className = `verdict ${v[0]}`; verdict.textContent = v[1];
  const nextScan = d.clamav.lastScan ? Math.min(1, (now() - d.clamav.lastScan) / d.clamav.scanInterval) : 0;
  core.update({
    status: st, scanFrac: nextScan,
    active: items.filter((i) => wsState(i) === "active").length,
    sats: items.filter((i) => !i.wiped).slice(0, 60).map((i) => ({
      id: i.id, state: wsState(i), r: 3 + Math.min(5, Math.log10((i.size || 1) + 1) / 2),
      label: `${STATE_WORD[wsState(i)]} · ${fmtBytes(i.size)} · ${i.files} files`,
    })),
  });
  $("#layer-legend").innerHTML = LAYERS.map((L) => {
    const s = st[L.key] || "off";
    return `<li><i style="background:${s === "ok" ? "var(--air)" : s === "warn" ? "var(--warn)" : s === "bad" ? "var(--bad)" : "var(--off)"}"></i>${esc(L.name)}</li>`;
  }).join("");
}

function kpi(id, label, icon, color, sub) {
  return `<div class="kpi" id="${id}" style="--kc:var(--${color})"><div class="lbl" style="color:var(--${color})">${icon}<span>${esc(label)}</span></div><div class="val" data-v="0">0</div><div class="sub">${sub}</div></div>`;
}
function setKpi(id, value, sub, fmt) {
  const el = $(`#${id}`); if (!el) return;
  const v = $(".val", el), prev = Number(v.dataset.v || 0);
  if (typeof value === "number") countUp(v, value, fmt); else v.textContent = value;
  if (sub != null) $(".sub", el).innerHTML = sub;
  if (typeof value === "number" && prev && value > prev) { el.classList.remove("flash"); void el.offsetWidth; el.classList.add("flash"); }
}

function renderOverview(d) {
  const k = $("#kpis");
  if (!k.children.length) {
    k.innerHTML = kpi("k-ws", "Workspaces", glyph.pods, "air", "") + kpi("k-runs", "Sandbox runs, 24 h", glyph.bolt, "signal", "")
      + kpi("k-threat", "Threats contained", glyph.shield, "bad", "") + kpi("k-dns", "DNS lookups blocked", glyph.dns, "sealed", "")
      + kpi("k-sigs", "Malware signatures", glyph.vault, "ok", "") + kpi("k-streak", "Clean streak", glyph.streak, "warn", "");
  }
  const items = d.workspaces.items, live = items.filter((i) => !i.wiped);
  const act = items.filter((i) => wsState(i) === "active").length;
  setKpi("k-ws", live.length, `<span class="st-active">${act} active</span> · ${items.length - live.length} wiped`);
  const runs24 = items.reduce((a, i) => a + (i.runs24 || 0), 0);
  setKpi("k-runs", runs24, `${fmtNum(items.reduce((a, i) => a + (i.runs || 0), 0))} in Falco's history`);
  const inc = incidents(d);
  setKpi("k-threat", inc.length, inc[0] ? `last: ${esc(inc[0].what)}` : "nothing has needed stopping");
  setKpi("k-dns", d.dns.ok ? d.dns.blocked : "—", d.dns.ok ? `of ${fmtNum(d.dns.queries)} lookups` : "metrics unavailable");
  setKpi("k-sigs", d.clamav.totalSigs, d.clamav.lastUpdate ? `checked ${esc(ago(d.clamav.lastUpdate))}` : "update pending");
  const since = inc[0]?.t || d.falco.since || now();
  setKpi("k-streak", fmtDur(now() - since), inc[0] ? "since the last contained threat" : "since monitoring began");

  renderFeed($("#ov-feed"), 14);
  const hot = [...items].filter((i) => !i.wiped).sort((a, b) => Math.max(b.lastUsed || 0, b.lastRun || 0) - Math.max(a.lastUsed || 0, a.lastRun || 0)).slice(0, 5);
  $("#ov-pods").innerHTML = hot.length ? hot.map(podHTML).join("") : emptyArt("No conversation workspaces yet");
  bindPods($("#ov-pods"));
  $("#ov-scan").innerHTML = scanSummary(d);
  timeline($("#ov-timeline"), d.falco.hoursSandbox, $("#ov-legend"));
}

function scanSummary(d) {
  const c = d.clamav, age = c.lastScan ? now() - c.lastScan : null, next = c.lastScan ? Math.max(0, c.lastScan + c.scanInterval - now()) : null;
  const clean = !c.detections.length || (c.lastScan && isoT(c.detections[0].time) < c.lastScan - 1);
  return `<div class="radar-info">
    <div><div class="muted small">LAST SCAN</div><div class="big ${clean ? "st-active" : "st-flag"}">${clean ? "Clean ✓" : "Detection"}</div><div class="muted small">${age != null ? `${esc(fmtDur(age))} ago · next in ${esc(fmtDur(next))}` : "waiting for the first scan"}</div></div>
    <div><div class="muted small">FILES WATCHED</div><div class="big">${fmtNum(c.filesInScope)}</div></div>
    <div><div class="muted small">QUARANTINE</div><div class="big ${c.quarantine.length ? "st-flag" : ""}">${c.quarantine.length}</div></div></div>`;
}

// ----- feed
function feedLi(e, fresh) {
  return `<li class="${fresh ? "fresh" : ""}"><span class="pri" style="background:${priColor(e.pri)}"></span>
    <div class="t1"><span class="rule">${esc(e.rule)}</span>${e.container ? `<span class="ctr">${esc(e.container)}</span>` : ""}<span class="when" title="${esc(new Date(e.t * 1000).toISOString())}">${esc(clock(e.t))}</span></div>
    <div class="msg">${esc(e.msg)}</div></li>`;
}
function renderFeed(ol, n = 80, freshSeq = 0) {
  const list = S.feed.filter((e) => inScope(e) && (!S.feedMinWarn || priRank(e.pri) <= 4)).slice(-n).reverse();
  ol.innerHTML = list.length ? list.map((e) => feedLi(e, e.seq > freshSeq && freshSeq)).join("") : `<li style="display:block">${emptyArt("No events in this view yet")}</li>`;
}

// ----- timeline chart (stacked bars)
function timeline(el, hours, legendEl) {
  const W = el.clientWidth || 600, H = el.clientHeight || 180, pad = { l: 34, r: 6, t: 8, b: 20 };
  const iw = W - pad.l - pad.r, ih = H - pad.t - pad.b, n = hours.length, bw = iw / n;
  const stacks = hours.map((h) => PRI_GROUPS.map((g) => g.pri.reduce((a, p) => a + (h[p] || 0), 0)));
  const max = Math.max(1, ...stacks.map((s) => s.reduce((a, b) => a + b, 0)));
  const step = Math.pow(10, Math.floor(Math.log10(max))), top = Math.ceil(max / step) * step;
  const y = (v) => pad.t + ih - (v / top) * ih;
  let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Falco events per hour"><g class="grid">`;
  for (let k = 0; k <= 4; k++) { const v = (top * k) / 4; svg += `<line x1="${pad.l}" x2="${W - pad.r}" y1="${y(v)}" y2="${y(v)}"/>`; }
  svg += `</g><g class="axis">`;
  for (let k = 0; k <= 4; k += 2) { const v = (top * k) / 4; svg += `<text x="${pad.l - 6}" y="${y(v) + 3}" text-anchor="end">${v >= 1000 ? (v / 1000).toFixed(v % 1000 ? 1 : 0) + "k" : Math.round(v)}</text>`; }
  hours.forEach((h, i) => {
    const d = new Date(h.h * 1000);
    if (d.getHours() % 6 === 0) svg += `<text x="${pad.l + i * bw + bw / 2}" y="${H - 5}" text-anchor="middle">${d.getHours() === 0 ? d.toLocaleDateString([], { month: "short", day: "numeric" }) : String(d.getHours()).padStart(2, "0") + ":00"}</text>`;
  });
  svg += `</g><g>`;
  stacks.forEach((s, i) => {
    let acc = 0;
    const x0 = pad.l + i * bw + 1, bwi = Math.max(1, bw - 2);
    s.forEach((v, gi) => {
      if (!v) return;
      const y1 = y(acc + v), hgt = y(acc) - y1 - (acc ? 1 : 0);
      svg += `<rect class="bar" data-i="${i}" x="${x0}" y="${y1}" width="${bwi}" height="${Math.max(1, hgt)}" rx="${gi === s.findLastIndex((q) => q) ? 2 : 0}" fill="${PRI_GROUPS[gi].color()}"/>`;
      acc += v;
    });
    svg += `<rect class="hit" data-i="${i}" x="${pad.l + i * bw}" y="${pad.t}" width="${bw}" height="${ih}"/>`;
  });
  svg += `</g></svg>`;
  el.innerHTML = svg;
  if (legendEl) legendEl.innerHTML = PRI_GROUPS.map((g) => `<span><i style="background:${g.color()}"></i>${g.label}</span>`).join("");
  $$(".hit", el).forEach((r) => {
    r.addEventListener("mousemove", (e) => {
      const i = Number(r.dataset.i), h = hours[i], s = stacks[i];
      $$("rect.bar", el).forEach((b) => b.classList.toggle("dim", b.dataset.i !== r.dataset.i));
      showTip(`<b>${esc(dayTime(h.h))}</b>${PRI_GROUPS.map((g, gi) => `<div class="row"><span><i style="background:${g.color()}"></i>${g.label}</span><b>${fmtNum(s[gi])}</b></div>`).join("")}`, e.clientX, e.clientY);
    });
    r.addEventListener("mouseleave", () => { hideTip(); $$("rect.bar", el).forEach((b) => b.classList.remove("dim")); });
  });
}

// ----- workspaces
function podHTML(i) {
  const st = wsState(i), last = Math.max(i.lastUsed || 0, i.lastRun || 0) || i.created;
  const left = i.wipeAt ? Math.max(0, i.wipeAt - now()) : 0, frac = i.wiped ? 0 : Math.min(1, left / (S.data.workspaces.idleSeconds || 86400));
  const C = 2 * Math.PI * 26, col = st === "flag" ? "var(--bad)" : frac < 0.15 ? "var(--warn)" : st === "active" ? "var(--ok)" : "var(--air)";
  return `<button class="pod ${st}" data-id="${i.id}" style="--pc:hsl(${hueOf(i.id)} 80% 60%)" title="Open workspace ${esc(shortId(i.id))}">
    <div class="ring"><svg viewBox="0 0 58 58"><circle cx="29" cy="29" r="26" fill="none" stroke="var(--line)" stroke-width="3"/>
      <circle cx="29" cy="29" r="26" fill="none" stroke="${col}" stroke-width="3" stroke-linecap="round" stroke-dasharray="${C}" stroke-dashoffset="${C * (1 - frac)}" transform="rotate(-90 29 29)" style="transition:stroke-dashoffset 1s"/></svg>
      <div class="ident">${identicon(i.id)}</div></div>
    <div style="min-width:0"><div class="state st-${st}">${esc(STATE_WORD[st].split(" ·")[0])}</div><div class="pid">${esc(shortId(i.id))}</div>
      <div class="meta"><span>${esc(fmtBytes(i.size))}</span><span>${fmtNum(i.files)} files</span><span>${fmtNum(i.runs)} runs</span>
      <span>${esc(last ? ago(last) : "unused")}</span>${!i.wiped ? `<span title="Wiped when this reaches zero">⌛ ${esc(fmtDur(left))}</span>` : ""}</div></div></button>`;
}
function bindPods(root) { $$(".pod", root).forEach((p) => (p.onclick = () => openWorkspace(p.dataset.id))); }

function renderWorkspaces(d) {
  const W = d.workspaces, disk = W.disk || {}, used = (disk.total || 0) - (disk.free || 0);
  const wsBytes = W.items.reduce((a, i) => a + i.size, 0);
  $("#ws-disk").innerHTML = `<div class="disk"><div class="disk-nums"><span><b>${esc(fmtBytes(used))}</b> used</span><span><b>${esc(fmtBytes(disk.free))}</b> free of ${esc(fmtBytes(disk.total))}</span></div>
    <div class="disk-bar"><span style="width:${(wsBytes / (disk.total || 1)) * 100}%;background:linear-gradient(90deg,var(--air),var(--signal))" title="Conversation workspaces"></span>
    <span style="width:${(Math.max(0, used - wsBytes) / (disk.total || 1)) * 100}%;background:var(--off)" title="Template, worker state and temp files"></span></div>
    <div class="legend"><span><i style="background:var(--air)"></i>Workspaces ${esc(fmtBytes(wsBytes))}</span><span><i style="background:var(--off)"></i>Template, state, temp ${esc(fmtBytes(Math.max(0, used - wsBytes)))}</span></div>
    <div class="muted small">Template: ${esc(fmtBytes(W.template.size))}, ${fmtNum(W.template.files)} files${W.template.quarantined ? ' · <button class="chip" id="tpl-release">quarantined: open</button>' : ""} · scanned ${esc(ago(W.scannedAt))}</div></div>`;
  if ($("#tpl-release")) $("#tpl-release").onclick = openTemplate;
  const by = (s) => W.items.filter((i) => wsState(i) === s).length;
  $("#ws-lifecycle").innerHTML = [
    ["active", by("active"), "Active", "used in the last 10 min"], ["idle", by("idle") + by("queued"), "Idle", "wiped after 24 h unused"],
    ["wiped", by("wiped"), "Wiped", "deleted at next worker start"], ["flag", by("flag") + by("releasing"), "Quarantined", "open one to release it"],
  ].map(([k, n, l, dsc]) => `<div class="lc-step"><div class="n st-${k}">${n}</div><div class="l">${l}</div><div class="d">${dsc}</div></div>`).join("");
  const f = S.wsFilter, list = W.items.filter((i) => f === "all" || wsState(i) === f || (f === "idle" && wsState(i) === "queued") || (f === "flag" && wsState(i) === "releasing"));
  $("#ws-pods").innerHTML = list.length ? list.map(podHTML).join("") : emptyArt("Nothing here");
  bindPods($("#ws-pods"));
}
$$("#ws-filter .chip").forEach((c) => (c.onclick = () => {
  $$("#ws-filter .chip").forEach((x) => x.classList.toggle("on", x === c)); S.wsFilter = c.dataset.f; renderAll();
}));

// ----- falco
function renderFalco(d) {
  const F = d.falco, k = $("#falco-kpis");
  if (!k.children.length) {
    k.innerHTML = kpi("f-24", "Events, 24 h", glyph.eye, "air", "") + kpi("f-crit", "Critical +, 24 h", glyph.shield, "bad", "")
      + kpi("f-warn", "Warnings, 24 h", glyph.bolt, "warn", "") + kpi("f-kills", "Kill-switch trips", glyph.streak, "signal", "");
  }
  const all = S.feedScope === "all", l = all ? F.last24 : F.last24Sandbox, rules = all ? F.rules24 : F.rules24Sandbox;
  setKpi("f-24", Object.values(l).reduce((a, b) => a + b, 0), `${fmtNum(F.total)} since ${F.since ? esc(dayTime(F.since)) : "start"}`);
  setKpi("f-crit", (l.Emergency || 0) + (l.Alert || 0) + (l.Critical || 0), "stop the worker when inside it");
  setKpi("f-warn", l.Warning || 0, all ? "all containers" : "sandbox containers");
  const trips = d.edr.filter((e) => e.stopped);
  setKpi("f-kills", trips.length, trips[0] ? `last ${esc(ago(isoT(trips[0].time)))}` : "never tripped");
  timeline($("#falco-timeline"), all ? F.hours : F.hoursSandbox, $("#falco-legend"));
  $("#falco-scope-note").textContent = all ? "all containers" : "sandbox containers + any Critical";
  const max = Math.max(1, ...rules.map((r) => r[1]));
  $("#falco-rules").innerHTML = rules.length ? rules.map(([r, n], i) => `<div class="bar-row"><span class="name">${esc(r)}</span><span class="n">${fmtNum(n)}</span><div class="track"><div class="fill" style="width:${(n / max) * 100}%;animation-delay:${i * 40}ms"></div></div></div>`).join("") : emptyArt("No events in 24 hours");
  $("#falco-kills").innerHTML = trips.length ? trips.slice(0, 30).map((e) => `<li><div class="tt">${esc(dayTime(isoT(e.time)))} · ${esc(e.source)}</div><b>${esc(e.rule)}</b><div class="td">${esc(e.detail.slice(0, 260))}</div></li>`).join("") : `<li style="--tc:var(--ok)">${emptyArt("The kill switch has never needed to fire")}</li>`;
  if (!S.feedPaused) renderFeed($("#falco-feed"), 120);
  $("#falco-uploads").innerHTML = F.uploads.length ? F.uploads.slice().reverse().map((e) => feedLi(e)).join("") : `<li style="display:block">${emptyArt("No upload commands seen")}</li>`;
}
$$("#feed-filter .chip").forEach((c) => (c.onclick = () => {
  if (c.dataset.scope) { S.feedScope = c.dataset.scope; $$("#feed-filter [data-scope]").forEach((x) => x.classList.toggle("on", x === c)); }
  if (c.dataset.min) { S.feedMinWarn = !S.feedMinWarn; c.classList.toggle("on", S.feedMinWarn); }
  if (c.dataset.pause) { S.feedPaused = !S.feedPaused; c.classList.toggle("on", S.feedPaused); c.textContent = S.feedPaused ? "Paused" : "Pause"; }
  renderAll();
}));

// ----- clamav
function renderClam(d) {
  const c = d.clamav, newest = Math.max(0, ...c.databases.map((b) => b.builtEpoch || 0));
  $("#clam-vault").innerHTML = `<div class="vault-big"><span class="val" data-v="0" id="sigs-big">0</span><span class="muted">signatures loaded by clamd</span></div>
    <div class="muted small">${c.lastUpdate ? `Update check ${esc(ago(c.lastUpdate))} · every 2 h with a fresh anonymous install ID` : "No update check recorded yet"}${newest ? ` · newest signatures built ${esc(ago(newest))}` : ""}</div>
    <div class="dbs">${c.databases.map((b) => `<div class="db"><div class="dn">${esc(b.name)}</div><div class="dv">v${esc(b.version)}</div><div class="dd">${fmtNum(b.sigs)} signatures</div><div class="dd">built ${esc(b.built.replace(/-(\d\d) /, ":$1 "))}</div></div>`).join("")}</div>`;
  const big = $("#sigs-big"); big.dataset.v = S.prev.sigsShown || 0; countUp(big, c.totalSigs, fmtNum, 1400); S.prev.sigsShown = c.totalSigs;
  radar.update(d.workspaces.items, c.lastScan, c.scanInterval);
  $("#radar-info").innerHTML = scanSummary(d);
  $("#clam-detections").innerHTML = c.detections.length ? c.detections.map((x) => `<li><div class="tt">${esc(dayTime(isoT(x.time)))}</div><b>${esc(x.signature)}</b><div class="td">${esc(x.file)}</div></li>`).join("") : `<li style="--tc:var(--ok)">${emptyArt("No malware found, ever")}</li>`;
  $("#clam-quarantine").innerHTML = c.quarantine.length ? c.quarantine.map((q) => `<div class="cell"><b>${esc(q.name)}</b>${esc(fmtBytes(q.size))} · ${esc(dayTime(q.mtime))}</div>`).join("") : emptyArt("Quarantine is empty");
}

// ----- network
function renderNetwork(d) {
  const n = d.dns;
  if (n.ok) {
    const allowed = Math.max(0, n.queries - n.blocked), tot = Math.max(1, n.queries), pct = (n.blocked / tot) * 100;
    const R = 80, C = 2 * Math.PI * R, bl = (n.blocked / tot) * C;
    const listMax = Math.max(1, ...Object.values(n.lists));
    $("#dns").innerHTML = `<div class="dns-wrap"><svg class="donut" viewBox="0 0 200 200" role="img" aria-label="DNS lookups allowed and blocked">
        <circle cx="100" cy="100" r="${R}" fill="none" stroke="var(--air)" stroke-width="18" opacity=".85"/>
        <circle cx="100" cy="100" r="${R}" fill="none" stroke="var(--bad)" stroke-width="18" stroke-dasharray="${bl} ${C}" transform="rotate(-90 100 100)" style="transition:stroke-dasharray 1s"/>
        <text x="100" y="96" text-anchor="middle" font-size="30" font-weight="700">${pct.toFixed(pct < 10 ? 1 : 0)}%</text>
        <text x="100" y="118" text-anchor="middle" font-size="11" fill="var(--ink-2)">BLOCKED</text></svg>
      <div><div class="legend" style="margin-bottom:10px"><span><i style="background:var(--air)"></i>Allowed ${fmtNum(allowed)}</span><span><i style="background:var(--bad)"></i>Blocked ${fmtNum(n.blocked)}</span></div>
      <div class="muted small" style="margin-bottom:8px">Domains on each block list</div>
      <div class="bars">${Object.entries(n.lists).sort((a, b) => b[1] - a[1]).map(([g, v]) => `<div class="bar-row"><span class="name">${esc(g)}</span><span class="n">${fmtNum(v)}</span><div class="track"><div class="fill" style="width:${(v / listMax) * 100}%"></div></div></div>`).join("")}</div></div></div>`;
  } else $("#dns").innerHTML = emptyArt(`DNS metrics unavailable (${n.error || "code_dns"})`);
  const P = [
    ["Web ports only", "TCP 80 and 443; everything else is reset, UDP is refused", "air"],
    ["No LAN", "Private ranges and your own public IP are unreachable", "air"],
    ["Country and network blocks", "High-risk countries and hosting networks, refreshed daily", "signal"],
    ["DNS through code_dns only", "Other resolvers, DoH and DNS-over-TLS are blocked", "signal"],
    ["Upload cap", "Sustained uploads are throttled after a short burst", "warn"],
    ["IPv6 off", "All IPv6 traffic is dropped", "off"],
  ];
  $("#policy").innerHTML = P.map(([t, s, c]) => `<li><svg viewBox="0 0 24 24" fill="none" stroke="var(--${c})" stroke-width="2"><path d="M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5z"/></svg><div><b>${esc(t)}</b><small>${esc(s)}</small></div></li>`).join("");
  const E = d.falco.egress24, m = Math.max(1, ...E.byContainer.map((x) => x[1]));
  $("#egress-who").innerHTML = E.byContainer.length ? E.byContainer.map(([w, v], i) => `<div class="bar-row"><span class="name">${esc(w)}</span><span class="n">${fmtNum(v)}</span><div class="track"><div class="fill" style="width:${(v / m) * 100}%;animation-delay:${i * 40}ms"></div></div></div>`).join("") : emptyArt("No outbound connections in 24 hours");
  $("#egress-dest").innerHTML = E.topDest.length ? E.topDest.map((x) => `<div class="dest"><div><div class="ip">${esc(x.ip)}</div><div class="who">${esc(x.who)}</div></div><b class="mono">${fmtNum(x.n)}</b></div>`).join("") : emptyArt("Nothing yet");
}

// ----- services
const GROUPS = { sandbox: "Sandbox", network: "Network", edr: "Runtime detection", antivirus: "Antivirus", lifecycle: "Lifecycle" };
function spark(stats, key, color, maxV) {
  if (!stats.length) return `<svg viewBox="0 0 100 30"></svg>`;
  const vals = stats.map((s) => s[key]), mx = maxV || Math.max(1, ...vals) * 1.15;
  const pts = vals.map((v, i) => `${(i / Math.max(1, vals.length - 1)) * 100},${30 - (v / mx) * 28}`);
  return `<svg viewBox="0 0 100 30" preserveAspectRatio="none"><polygon points="0,30 ${pts.join(" ")} 100,30" fill="${color}" opacity=".15"/><polyline points="${pts.join(" ")}" fill="none" stroke="${color}" stroke-width="1.6" vector-effect="non-scaling-stroke"/></svg>`;
}
function renderServices(d) {
  const by = {};
  d.containers.forEach((c) => (by[c.group] ||= []).push(c));
  $("#services").innerHTML = (d.gateError ? `<div class="panel">${emptyArt(d.gateError)}</div>` : "") + Object.entries(GROUPS).filter(([g]) => by[g]).map(([g, label]) => `
    <div class="svc-group"><h2>${esc(label)}</h2><div class="svcs">${by[g].map((c) => {
      const s = cState(c), last = c.stats.at(-1), up = c.running && c.startedAt ? now() - isoT(c.startedAt) : null;
      return `<div class="svc"><div class="h"><span class="led ${s}"></span><div style="min-width:0"><div class="nm">${esc(c.name)}</div><div class="role">${esc(c.role)}</div></div></div>
        <div class="stat"><span>${esc(c.status || "?")}${c.health ? ` · ${esc(c.health)}` : ""}</span>${up != null ? `<span>up ${esc(fmtDur(up))}</span>` : ""}<span>restarts ${c.restartCount ?? 0}</span></div>
        ${c.running ? `<div class="sparks"><div class="spark"><div class="lbl"><span>CPU</span><span>${last ? last.cpu.toFixed(1) + "%" : "…"}</span></div>${spark(c.stats, "cpu", "var(--air)")}</div>
        <div class="spark"><div class="lbl"><span>Memory</span><span>${last ? fmtBytes(last.mem) : "…"}</span></div>${spark(c.stats, "mem", "var(--signal)", last?.memMax && last.memMax < 2 ** 50 ? last.memMax : 0)}</div></div>` : ""}
        <div class="acts"><button class="btn" data-logs="${esc(c.name)}">Logs</button>
        ${c.name === "sandbox_console" ? "" : c.running
          ? `<button class="btn hold" data-op="restart" data-name="${esc(c.name)}" style="--hold-c:var(--warn-soft)"><span>Hold to restart</span></button><button class="btn hold danger" data-op="stop" data-name="${esc(c.name)}"><span>Hold to stop</span></button>`
          : `<button class="btn" data-op="start" data-name="${esc(c.name)}"><span>Start</span></button>`}</div></div>`;
    }).join("")}</div></div>`).join("");
  $$("#services [data-logs]").forEach((b) => (b.onclick = () => openLogs(b.dataset.logs)));
  $$("#services [data-op]").forEach((b) => {
    const go = () => containerAction(b.dataset.name, b.dataset.op, b);
    b.classList.contains("hold") ? hold(b, go) : (b.onclick = go);
  });
}

// ------------------------------------------------------------------ actions
function hold(btn, done, ms = 1100) {
  let raf = 0, t0 = 0;
  const stop = () => { cancelAnimationFrame(raf); btn.style.setProperty("--p", 0); t0 = 0; };
  const tick = (t) => {
    const p = Math.min(1, (t - t0) / ms); btn.style.setProperty("--p", p);
    if (p >= 1) { stop(); btn.classList.add("armed"); setTimeout(() => btn.classList.remove("armed"), 300); done(); return; }
    raf = requestAnimationFrame(tick);
  };
  const start = (e) => { if (e.type === "keydown" && (e.repeat || (e.key !== "Enter" && e.key !== " "))) return; e.preventDefault(); t0 = performance.now(); raf = requestAnimationFrame(tick); };
  btn.addEventListener("pointerdown", start); btn.addEventListener("keydown", start);
  ["pointerup", "pointerleave", "keyup", "blur"].forEach((ev) => btn.addEventListener(ev, stop));
  btn.addEventListener("click", (e) => e.preventDefault());
}
async function containerAction(name, op, btn) {
  if (btn) btn.disabled = true;
  toast(`${op[0].toUpperCase() + op.slice(1)}ing ${name}…`, "", "air", 2500);
  try {
    await api("/api/action", { method: "POST", body: JSON.stringify({ kind: "container", name, op }) });
    toast(`${name}: ${op} done`, "", "ok");
  } catch (e) { toast(`${name}: ${op} failed`, e.message, "bad", 7000); }
  refresh();
}
$$("[data-action]").forEach((b) => (b.onclick = async () => {
  b.disabled = true;
  const what = b.dataset.action === "scan" ? "Scan started" : "Signature update started";
  try {
    await api("/api/action", { method: "POST", body: JSON.stringify({ kind: b.dataset.action }) });
    toast(what, b.dataset.action === "scan" ? "Results appear here in a minute or two." : "clamd reloads new signatures on its own.", "ok");
  } catch (e) { toast("Could not start it", e.message, "bad"); }
  setTimeout(() => (b.disabled = false), 4000); refresh();
}));

// ------------------------------------------------------------------ drawers
function openDrawer(html) {
  $("#drawer-body").innerHTML = html; $("#drawer").hidden = false;
  $$("#drawer [data-close]").forEach((x) => (x.onclick = closeDrawer));
}
function closeDrawer() { $("#drawer").hidden = true; clearInterval(S.logTimer); S.drawer = null; }

const quarantinedNow = (d) => [...(d.workspaces.template.quarantined ? [{ ...d.workspaces.template, id: "template" }] : []), ...d.workspaces.items.filter((i) => i.quarantined)];
function releaseHTML(i) {
  if (!i.quarantined) return "";
  return `<div class="release"><b class="st-flag">Quarantined${i.quarantine?.at ? " " + esc(ago(i.quarantine.at)) : ""}</b>
    <p class="muted small">${esc(i.quarantine?.reason || "")}. Until it is released, every command here fails with error 409. Releasing restarts the sandbox worker (about 30 seconds) and keeps the files that are there; a half-finished command may have left incomplete ones.</p>
    ${i.releaseFailed ? `<p class="st-flag small">The last release did not work (${esc(ago(i.releaseFailed))}). The code_worker logs in Services say why.</p>` : ""}
    ${i.releasing ? `<p class="small">Releasing… the worker is restarting.</p>` : `<button class="btn hold" id="release-btn"><span>Hold to release</span></button>`}</div>`;
}
function bindRelease(id) {
  const b = $("#release-btn");
  if (b) hold(b, async () => {
    b.disabled = true; toast("Releasing the workspace…", "The worker restarts, about 30 seconds.", "air", 5000);
    try { await api("/api/action", { method: "POST", body: JSON.stringify({ kind: "release", id }) }); S.releasing = id; closeDrawer(); }
    catch (e) { b.disabled = false; toast("Not released", e.message, "bad", 9000); }
    refresh();
  }, 1100);
}
function openTemplate() {
  const t = S.data.workspaces.template; S.drawer = { kind: "ws", id: "template" };
  openDrawer(`<h3>Shared template</h3><p class="muted small">Every new conversation starts as a copy of it.</p>${releaseHTML(t)}`); bindRelease("template");
}

async function openWorkspace(id) {
  const i = S.data.workspaces.items.find((x) => x.id === id); if (!i) return;
  S.drawer = { kind: "ws", id };
  const st = wsState(i);
  openDrawer(`<div style="display:flex;gap:14px;align-items:center"><div style="width:64px;height:64px;border-radius:14px;overflow:hidden;flex:none">${identicon(id, 64)}</div>
    <div style="min-width:0"><h3>Workspace ${esc(shortId(id))}</h3><div class="state st-${st}">${esc(STATE_WORD[st])}</div></div></div>
    <div class="mono small muted" style="overflow-wrap:anywhere;margin-top:8px">${esc(id)}</div>
    <div class="kv"><div><span>Size</span><b>${esc(fmtBytes(i.size))}</b></div><div><span>Files</span><b>${fmtNum(i.files)}</b></div><div><span>Runs</span><b>${fmtNum(i.runs)}</b></div>
      <div><span>Last used</span><b>${esc(ago(Math.max(i.lastUsed || 0, i.lastRun || 0) || null))}</b></div><div><span>Created</span><b>${esc(i.created ? dayTime(i.created) : "?")}</b></div>
      <div><span>Auto-wipe</span><b>${i.wiped ? "done" : esc(i.wipeAt ? "in " + fmtDur(i.wipeAt - now()) : "?")}</b></div></div>
    ${releaseHTML(i)}
    <h2>Activity, last 48 hours</h2><div id="ws-act" class="chart" style="height:70px;margin:8px 0 14px"></div>
    <div class="drawer-actions">${!i.wiped && !i.wipeRequested ? `<button class="btn hold danger" id="wipe-btn"><span>Hold to wipe now</span></button>` : ""}
      <span class="muted small" style="align-self:center">${i.wiped ? "Already wiped. The worker deletes it at its next start." : "Wiping removes every file and its git history; the chat gets a fresh workspace next time."}</span></div>
    <h2>Runs in this workspace</h2><ol class="runs mini-runs" id="ws-runs"><li class="muted small">Loading…</li></ol>
    <h2>Files (newest first)</h2><div class="files-wrap" style="margin-top:8px"><table class="files" id="ws-files"><tr><td class="muted">Loading…</td></tr></table></div>`);
  bindRelease(id);
  const wb = $("#wipe-btn");
  if (wb) hold(wb, async () => {
    try { await api("/api/action", { method: "POST", body: JSON.stringify({ kind: "wipe", id }) }); toast("Wipe queued", "The reaper wipes it within 10 seconds.", "warn"); closeDrawer(); refresh(); }
    catch (e) { toast("Wipe failed", e.message, "bad"); }
  }, 1500);
  api(`/api/executions?ws=${id}`).then((r) => {
    const el = $("#ws-runs"); if (!el || S.drawer?.id !== id) return;
    el.innerHTML = r.executions.length ? r.executions.slice(0, 12).map((e) => window.runItemHTML ? window.runItemHTML(e) : "").join("") : '<li class="muted small">No runs recorded</li>';
    $$("[data-run]", el).forEach((b) => (b.onclick = () => { closeDrawer(); window.openRun && window.openRun(b.dataset.run); }));
  }).catch(() => {});
  try {
    const f = await api(`/api/workspace?id=${id}`);
    if (S.drawer?.id !== id) return;
    // shared/out (the agents' hand-over folder) first, then everything else newest first
    const out = f.files.filter((x) => x.path.startsWith("shared/out/")), rest = f.files.filter((x) => !x.path.startsWith("shared/out/"));
    const dl = (x) => i.quarantined || i.wiped ? "" : `<a class="dl" href="/download/${id}/${x.path.split("/").map(encodeURIComponent).join("/")}" title="Download to this computer">download</a>`;
    const row = (x) => `<tr><td>${esc(x.path)}</td><td class="r">${esc(fmtBytes(x.size))}</td><td class="r">${esc(ago(x.mtime))}</td><td class="r">${dl(x)}</td></tr>`;
    $("#ws-files").innerHTML = f.files.length ? (out.length ? `<tr><td class="muted" colspan="4">Handed over by the agents (shared/out)</td></tr>` + out.map(row).join("") + `<tr><td class="muted" colspan="4">Everything else</td></tr>` : "")
      + rest.map(row).join("")
      + (f.truncated ? `<tr><td class="muted" colspan="4">First 400 files shown</td></tr>` : "") : `<tr><td class="muted">Empty</td></tr>`;
    const a = f.activity, mx = Math.max(1, ...a), bw = 100 / a.length;
    $("#ws-act").innerHTML = `<svg viewBox="0 0 100 30" preserveAspectRatio="none">${a.map((v, k) => v ? `<rect x="${k * bw + 0.15}" y="${30 - (v / mx) * 28}" width="${bw - 0.3}" height="${(v / mx) * 28}" fill="hsl(${hueOf(id)} 80% 60%)" rx=".4"/>` : `<rect x="${k * bw + 0.15}" y="29" width="${bw - 0.3}" height="1" fill="var(--line)"/>`).join("")}</svg>`;
  } catch (e) { $("#ws-files").innerHTML = `<tr><td class="st-flag">${esc(e.message)}</td></tr>`; }
}

function colorLog(line) {
  const s = esc(line);
  if (/\b(error|fail|denied|critical|found|stopped)\b/i.test(line)) return `<span class="e">${s}</span>`;
  if (/\b(warn|warning|retry|waiting)\b/i.test(line)) return `<span class="w">${s}</span>`;
  if (/\b(ok|clean|ready|listening|up-to-date|started)\b/i.test(line)) return `<span class="ok">${s}</span>`;
  return s;
}
async function openLogs(name) {
  S.drawer = { kind: "logs", name };
  openDrawer(`<h3>${esc(name)} logs</h3><div class="drawer-actions"><input class="search" id="log-q" placeholder="Filter lines…" aria-label="Filter log lines">
    <button class="chip on" id="log-follow">Follow</button></div><div class="logbox" id="logbox">Loading…</div>`);
  let follow = true, text = "";
  const draw = () => {
    const q = $("#log-q").value.toLowerCase(), box = $("#logbox"); if (!box) return;
    const lines = text.split("\n").filter((l) => !q || l.toLowerCase().includes(q)).slice(-1500);
    box.innerHTML = lines.map(colorLog).join("\n") || '<span class="muted">No lines</span>';
    if (follow) box.scrollTop = box.scrollHeight;
  };
  const load = async () => {
    try { const r = await api(`/api/logs?name=${encodeURIComponent(name)}&tail=800`); text = r.text || ""; draw(); }
    catch (e) { const b = $("#logbox"); if (b) b.textContent = e.message; }
  };
  $("#log-q").oninput = draw;
  $("#log-follow").onclick = (e) => { follow = !follow; e.target.classList.toggle("on", follow); };
  await load(); S.logTimer = setInterval(() => S.drawer?.kind === "logs" && follow && load(), 4000);
}

// ------------------------------------------------------------------ data flow
function diffEffects(d) {
  const p = S.prev;
  if (S.releasing) {
    const q = quarantinedNow(d).find((x) => x.id === S.releasing);
    if (!q) { toast("Workspace released", "Its chat can run commands again.", "ok", 6000); S.releasing = null; }
    else if (q.releaseFailed) { toast("Release did not work", "The code_worker logs in Services say why.", "bad", 12000); S.releasing = null; }
  }
  if (p.dnsBlocked != null && d.dns.ok && d.dns.blocked > p.dnsBlocked) core.threat(css("--signal"), Math.ceil((d.dns.blocked - p.dnsBlocked) / 2));
  if (p.lastScan && d.clamav.lastScan && d.clamav.lastScan > p.lastScan) {
    const fresh = d.clamav.detections.filter((x) => isoT(x.time) > p.lastScan - 5);
    fresh.length ? toast("ClamAV found malware", `${fresh[0].signature} in ${fresh[0].file}`, "bad", 10000)
      : toast("Scan clean ✓", `${fmtNum(d.clamav.filesInScope)} files checked`, "ok", 3000);
  }
  const nTrips = d.edr.filter((e) => e.stopped).length;
  if (p.edrCount != null && nTrips > p.edrCount) toast("Kill switch fired", d.edr[0].rule, "bad", 12000);
  if (p.totalSigs && d.clamav.totalSigs > p.totalSigs) toast("New malware signatures", `+${fmtNum(d.clamav.totalSigs - p.totalSigs)}`, "ok");
  Object.assign(p, { dnsBlocked: d.dns.ok ? d.dns.blocked : p.dnsBlocked, lastScan: d.clamav.lastScan, edrCount: nTrips, totalSigs: d.clamav.totalSigs });
}
async function refresh() {
  try {
    const d = await api("/api/overview");
    if (!S.feed.length) { S.feed = d.falco.recentSandbox.concat(d.falco.recent).sort((a, b) => a.seq - b.seq).filter((e, i, a) => !i || a[i - 1].seq !== e.seq); S.seq = d.falco.seq; }
    S.data = d; diffEffects(d); renderAll();
  } catch (e) { if (e.message !== "signed out") $("#live").className = "live off"; }
}
function stream() {
  const es = new EventSource(`/api/stream?since=${S.seq || 0}`);
  const live = $("#live");
  es.onopen = () => { live.className = "live on"; $("span", live).textContent = "live"; };
  es.onerror = () => { live.className = "live off"; $("span", live).textContent = "reconnecting"; };
  let lastFeedDraw = 0;
  es.addEventListener("falco", (m) => {
    const e = JSON.parse(m.data);
    if (e.seq <= S.seq) return;
    S.seq = e.seq; S.feed.push(e); if (S.feed.length > 800) S.feed.splice(0, S.feed.length - 800);
    if (inScope(e, "sandbox") && priRank(e.pri) <= 4) core.threat(priColor(e.pri));
    if (priRank(e.pri) <= 2 && SANDBOX.has(e.container)) toast(e.rule, e.container || "", "bad", 10000);
    const t = performance.now();
    if (inScope(e) && t - lastFeedDraw > 700) {
      lastFeedDraw = t;
      if (S.tab === "overview") renderFeed($("#ov-feed"), 14, e.seq - 1);
      if (S.tab === "falco" && !S.feedPaused) renderFeed($("#falco-feed"), 120, e.seq - 1);
    }
  });
}

setTab(location.hash.slice(1) || "overview", false);
refresh().then(stream);
setInterval(() => !document.hidden && refresh(), 5000);
