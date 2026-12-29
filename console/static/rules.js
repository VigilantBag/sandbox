// Rules tab: firewall, DNS and EDR rules the user manages (console/rules.py does the validation and writing).
"use strict";
(() => {
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const R = { view: null, draft: null, editing: null };
  const clone = (o) => JSON.parse(JSON.stringify(o));
  const dirty = () => R.view && JSON.stringify(strip(R.draft)) !== JSON.stringify(strip(R.view.rules));
  const strip = (d) => ({ firewall: d.firewall, dns: d.dns, edr: d.edr });

  async function call(path, body) {
    const r = await fetch(path, { method: body ? "POST" : "GET", credentials: "same-origin",
      headers: { "X-Console": "1", "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
    if (r.status === 401) { location.href = "/login"; throw new Error("signed out"); }
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
    return j;
  }
  const note = (t, b, tone) => (window.toast ? window.toast(t, b, tone) : alert(t + "\n" + (b || "")));

  window.loadRules = async (force = false) => {
    if (R.view && !force) return draw();
    try { R.view = await call("/api/rules"); R.draft = clone(R.view.rules); draw(); }
    catch (e) { $("#rules-fw").innerHTML = `<p class="muted">Could not load the rules: ${esc(e.message)}</p>`; }
  };

  // ---------------------------------------------------------- lists (chips + add box)
  function list(title, hint, items, onAdd, onRemove, placeholder, lock = []) {
    const id = "l" + Math.random().toString(36).slice(2, 8);
    R.handlers[id] = { onAdd, onRemove };
    return `<div class="rl-list"><h3>${esc(title)}</h3><p class="muted small">${hint}</p>
      <div class="chips rl-chips">${lock.map((x) => `<span class="chip rl-lock" title="Set in the project's .env">${esc(x)} · .env</span>`).join("")}
      ${items.map((x, i) => `<span class="chip on rl-item">${esc(x)}<button class="rl-x" data-rm="${id}:${i}" aria-label="Remove ${esc(x)}">✕</button></span>`).join("") || (lock.length ? "" : '<span class="muted small">none</span>')}</div>
      <form class="rl-add" data-add="${id}"><input placeholder="${esc(placeholder)}" aria-label="${esc(title)}: add" autocomplete="off" spellcheck="false"><button class="btn">Add</button></form></div>`;
  }

  function draw() {
    R.handlers = {};
    const d = R.draft, v = R.view, base = v.baseline;
    $("#rules-fw").innerHTML =
      list("Countries", "Two-letter codes (for example <code>br</code>): every address registered to that country.", d.firewall.countries,
        (x) => d.firewall.countries.push(...x.split(/[\s,]+/)), (i) => d.firewall.countries.splice(i, 1), "br, nl …", base.countries) +
      list("Networks (ASN)", "A provider's network number (for example <code>AS13335</code>): every address it announces.", d.firewall.asns,
        (x) => d.firewall.asns.push(...x.split(/[\s,]+/)), (i) => d.firewall.asns.splice(i, 1), "AS13335 …", base.asns) +
      list("Addresses and ranges", "A public IPv4 address or range (for example <code>198.51.100.0/24</code>). Private networks are already blocked.", d.firewall.nets,
        (x) => d.firewall.nets.push(...x.split(/[\s,]+/)), (i) => d.firewall.nets.splice(i, 1), "203.0.113.7 or 198.51.100.0/24", base.nets);
    $("#rules-dns").innerHTML =
      list("Blocked domains", "The domain and all its subdomains stop resolving. <code>*.example.com</code> blocks only the subdomains.", d.dns.block,
        (x) => d.dns.block.push(...x.split(/[\s,]+/)), (i) => d.dns.block.splice(i, 1), "example.com") +
      list("Allowed domains", "Exceptions: resolve this exact name even when a block list (new domains, threat intelligence, …) lists it. Use sparingly.", d.dns.allow,
        (x) => d.dns.allow.push(...x.split(/[\s,]+/)), (i) => d.dns.allow.splice(i, 1), "my-new-site.com");

    const kinds = v.kinds;
    $("#rules-edr").innerHTML = d.edr.rules.length ? `<table class="rl-table"><thead><tr><th>On</th><th>Name</th><th>Fires when the sandbox…</th><th>Then</th><th></th></tr></thead><tbody>${
      d.edr.rules.map((r, i) => `<tr class="${r.enabled ? "" : "off"}"><td><input type="checkbox" data-en="${i}" ${r.enabled ? "checked" : ""} aria-label="Enable ${esc(r.name)}"></td>
        <td><b>${esc(r.name)}</b>${r.note ? `<div class="muted small">${esc(r.note)}</div>` : ""}</td>
        <td>${esc(kinds[r.kind])}: <span class="mono">${r.values.map(esc).join(", ")}</span></td>
        <td>${r.action === "stop" ? '<span class="rl-stop">stops the worker</span>' : "alerts"}</td>
        <td class="rl-acts"><button class="btn" data-edit="${i}">Edit</button><button class="btn danger" data-del="${i}">Delete</button></td></tr>`).join("")}</tbody></table>`
      : '<p class="muted">No detections of your own yet. Add one to alert on (or stop) a program, a connection or a file access in the sandbox.</p>';
    if (R.editing) $("#rules-edr").insertAdjacentHTML("beforeend", editor(R.editing));

    $("#rules-shipped").innerHTML = `<table class="rl-table"><thead><tr><th>Detection</th><th>From</th><th>When it fires</th></tr></thead><tbody>${
      v.shipped.map((r) => {
        const cur = d.edr.shipped[r.name] || "default";
        const def = r.stops ? "stop the worker (default)" : "alert (default)";
        const opts = [["default", def]];
        if (r.stops) opts.push(["alert", "alert only, never stop"]);
        if (r.can_disable) opts.push(["off", "off"]);
        return `<tr class="${cur === "off" ? "off" : ""}"><td>${esc(r.name)}</td><td class="muted small">${esc(r.file)}</td>
          <td>${opts.length > 1 ? `<select data-ship="${esc(r.name)}" aria-label="${esc(r.name)}">${opts.map(([k, l]) => `<option value="${k}" ${k === cur ? "selected" : ""}>${esc(l)}</option>`).join("")}</select>` : `<span class="muted">${esc(def)}</span>`}</td></tr>`;
      }).join("")}</tbody></table>`;

    $("#rules-base").innerHTML = `<ul class="rl-base">${base.fixed.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>`;
    const dt = dirty();
    $("#rules-save").disabled = !dt; $("#rules-revert").disabled = !dt;
    $("#rules-dirty").textContent = dt ? "Unsaved changes" : (v.rules.saved_at ? `Saved ${new Date(v.rules.saved_at * 1000).toLocaleString()}` : "");
    wire();
  }

  function editor(e) {
    const kinds = R.view.kinds;
    const help = { program: "program names, for example nmap, socat", connect: "ports (22) or IPv4 addresses/ranges (1.2.3.0/24)",
      file_write: "absolute paths; a path ending in / covers everything under it", file_read: "absolute paths, for example /etc/shadow" };
    return `<form class="rl-edit" id="rl-edit"><h3>${e.index == null ? "New detection" : "Edit detection"}</h3>
      <label>Name<input name="name" value="${esc(e.name)}" maxlength="60" required></label>
      <label>Fires when the sandbox…<select name="kind">${Object.entries(kinds).map(([k, l]) => `<option value="${k}" ${k === e.kind ? "selected" : ""}>${esc(l)}</option>`).join("")}</select></label>
      <label>Values <span class="muted small" id="rl-help">${esc(help[e.kind])}</span><input name="values" value="${esc(e.values.join(", "))}" required></label>
      <label>Then<select name="action"><option value="alert" ${e.action === "alert" ? "selected" : ""}>alert (shows in Falco events)</option>
        <option value="stop" ${e.action === "stop" ? "selected" : ""}>stop the worker (kill switch)</option></select></label>
      <label>Note<input name="note" value="${esc(e.note || "")}" maxlength="300"></label>
      <div class="chips"><button class="btn btn-primary">Keep</button><button type="button" class="btn" id="rl-cancel">Cancel</button>
      <span class="muted small">Kept rules take effect when you press Save and apply.</span></div></form>`;
  }

  function wire() {
    $$("[data-rm]").forEach((b) => (b.onclick = () => { const [id, i] = b.dataset.rm.split(":"); R.handlers[id].onRemove(Number(i)); draw(); }));
    $$("[data-add]").forEach((f) => (f.onsubmit = (ev) => { ev.preventDefault(); const x = f.querySelector("input").value.trim(); if (!x) return;
      R.handlers[f.dataset.add].onAdd(x); draw(); }));
    $$("[data-en]").forEach((c) => (c.onchange = () => { R.draft.edr.rules[Number(c.dataset.en)].enabled = c.checked; draw(); }));
    $$("[data-del]").forEach((b) => (b.onclick = () => { const r = R.draft.edr.rules[Number(b.dataset.del)];
      if (confirm(`Delete the detection "${r.name}"?`)) { R.draft.edr.rules.splice(Number(b.dataset.del), 1); draw(); } }));
    $$("[data-edit]").forEach((b) => (b.onclick = () => { const i = Number(b.dataset.edit); R.editing = { ...clone(R.draft.edr.rules[i]), index: i }; draw(); }));
    $$("[data-ship]").forEach((s) => (s.onchange = () => {
      if (s.value === "off" && !confirm(`Turn "${s.dataset.ship}" off? Falco stops looking for it until you turn it back on.`)) { s.value = R.draft.edr.shipped[s.dataset.ship] || "default"; return; }
      if (s.value === "default") delete R.draft.edr.shipped[s.dataset.ship]; else R.draft.edr.shipped[s.dataset.ship] = s.value; draw(); }));
    const f = $("#rl-edit");
    if (f) {
      f.kind.onchange = () => { R.editing.kind = f.kind.value; R.editing.name = f.name.value; R.editing.values = f.values.value.split(/[\s,]+/).filter(Boolean); draw(); };
      $("#rl-cancel").onclick = () => { R.editing = null; draw(); };
      f.onsubmit = (ev) => { ev.preventDefault();
        const r = { id: R.editing.id, name: f.name.value.trim(), kind: f.kind.value, values: f.values.value.split(/[\s,]+/).filter(Boolean),
          action: f.action.value, note: f.note.value.trim(), enabled: R.editing.enabled ?? true };
        if (R.editing.index == null) R.draft.edr.rules.push(r); else R.draft.edr.rules[R.editing.index] = r;
        R.editing = null; draw(); };
    }
  }

  $("#rules-add").onclick = () => { R.editing = { name: "", kind: "program", values: [], action: "alert", enabled: true }; draw(); $("#rl-edit input")?.focus(); };
  $("#rules-revert").onclick = () => { R.draft = clone(R.view.rules); R.editing = null; draw(); };
  $("#rules-save").onclick = async () => {
    const b = $("#rules-save"); b.disabled = true;
    try {
      const out = await call("/api/action", { kind: "rules", rules: strip(R.draft) });
      R.view = out; R.draft = clone(out.rules); draw();
      const a = out.applied || {};
      $("#rules-applied").innerHTML = ["firewall", "dns", "edr"].map((k) => a[k] ? `<div>${esc(k.toUpperCase())}: ${esc(a[k])}</div>` : "").join("");
      note("Rules saved", "Applied to the sandbox; see Applied? for what each part reported.", "ok");
    } catch (e) { note("Rules not saved", e.message, "bad"); b.disabled = false; }
  };
  $("#rules-status-btn").onclick = async () => {
    try {
      const s = await call("/api/rules/status");
      $("#rules-status").innerHTML = Object.entries(s).map(([k, lines]) => `<h3>${esc(k)}</h3><pre class="rl-log">${esc((lines.length ? lines : ["nothing logged yet"]).join("\n"))}</pre>`).join("");
    } catch (e) { $("#rules-status").textContent = e.message; }
  };
  addEventListener("beforeunload", (e) => { if (dirty()) { e.preventDefault(); e.returnValue = ""; } });
})();
