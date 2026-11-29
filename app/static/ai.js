// AI Recon felület – vanilla JS, külső könyvtár nélkül (CSP: script-src 'self').
// Nézetek: #  → indító konzol + futáslista;  #ai-xxxxxxxxxx → egy futás élőben (mérők, gráf, napló, riport, diff).
"use strict";

(function () {
  const $ = (s, r) => (r || document).querySelector(s);
  const SVGNS = "http://www.w3.org/2000/svg";
  const RUN_RE = /^ai-[0-9a-f]{10}$/;
  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  // ------------------------------------------------------------------ szövegek
  const L = {
    hu: {
      kicker: "Önjáró felderítés · LLM-ügynök", back: "← Recon",
      lead: "Megadod a célt és a keretet, az ügynök pedig magától dönti el, mit vizsgáljon: felderít, szkennel, ellenőriz, követi a nyomokat, és a végén angol riportot ír. Csak a beépített, GET-alapú ellenőrzéseket hívhatja; a hatókört a kód kényszeríti.",
      chip_model: "modell", chip_tools: "eszköz", chip_scope: "CDN/felhő portscan tiltva",
      launch: "Indító konzol", launch_sub: "mission parameters",
      seeds: "Célpontok", seeds_hint: "Domain vagy nyilvános IP, szóközzel / vesszővel elválasztva (max. 10).",
      budget: "Keret", minutes: "Időkeret", depth: "Bővítési mélység",
      depth_hint: "Hány lépésre távolodhat el a megadott céloktól.",
      privacy: "Adatvédelem", anon: "Anonimizálás az LLM felé", anon_hint: "A szervezet domainje és IP-címei helyőrzőt kapnak.",
      authz: "Kijelentem, hogy írásos engedélyem van a célpontok és a hozzájuk tartozó infrastruktúra vizsgálatára.",
      go: "Indítás", est: "Tapasztalat: egy domain ~0,2–0,3 USD, 8–10 perc.",
      nokey: "A szerveren nincs beállítva Anthropic API-kulcs, ezért futás nem indítható.",
      busy: "Már fut egy AI Recon. Várd meg, vagy állítsd le.",
      runs: "Küldetésnapló", runs_count: (n) => `${n} futás`, no_runs: "Még nem volt AI Recon futás.",
      to_list: "← Küldetésnapló", stop: "Leállítás", stop_force: "Azonnali megszakítás", stopping: "leállítás kérve…",
      st: { running: "fut", done: "kész", partial: "részleges", canceled: "megszakítva", error: "hiba" },
      g_budget: "Keret", g_time: "Idő", g_hosts: "Hostok", g_find: "Találatok",
      alive: "él", scanned: "szkennelve", of: "/", min: "perc", crit: "kritikus",
      graph: "Felderítési gráf", graph_meta: (g, t, f) => `${g} cél · ${t} lépés · ${f} következtetés`,
      lg_core: "futás", lg_goal: "cél", lg_tool: "eszközhívás", lg_find: "következtetés",
      feed: "Élő napló", report: "AI riport", report_wait: "A riport a futás végén készül el…",
      report_none: "Ehhez a futáshoz nincs riport.",
      diff: "Változás az előző futáshoz", diff_none: "Nincs változás az előző futáshoz képest.",
      new_hosts: "Új hostok", gone_hosts: "Eltűnt hostok", changed: "Változott",
      links_inv: "Leltár a klasszikus nézetben", links_graph: "Kapcsolati gráf", links_rep: "Részletes riport",
      foot: "Csak engedélyezett célpontra · a futás költséggel jár",
      k: { goal: "CÉL", tool: "ESZKÖZ", note: "AI", find: "LELET", done: "KÉSZ", stop: "STOP", ref: "ELUTASÍTVA", sum: "RIPORT" },
      err: "Hiba", seeds_none: "Adj meg legalább egy domaint vagy nyilvános IP-t.",
    },
    en: {
      kicker: "Autonomous reconnaissance · LLM agent", back: "← Recon",
      lead: "Give it the targets and a budget; the agent decides on its own what to look at next: it discovers, scans, checks, follows leads, and writes an English report at the end. It can only call the built-in, GET-based checks, and the scope is enforced in code.",
      chip_model: "model", chip_tools: "tools", chip_scope: "no port scans of CDN/cloud",
      launch: "Launch console", launch_sub: "mission parameters",
      seeds: "Targets", seeds_hint: "Domains or public IPs, separated by spaces / commas (max 10).",
      budget: "Budget", minutes: "Time limit", depth: "Expansion depth",
      depth_hint: "How many steps it may move away from the targets.",
      privacy: "Privacy", anon: "Anonymize towards the LLM", anon_hint: "The organization's domains and IPs are replaced by placeholders.",
      authz: "I confirm I have written authorization to assess these targets and the infrastructure related to them.",
      go: "Launch", est: "Observed: one domain ~0.2–0.3 USD, 8–10 minutes.",
      nokey: "No Anthropic API key is configured on the server, so a run cannot be started.",
      busy: "An AI Recon run is already in progress. Wait for it or stop it.",
      runs: "Mission log", runs_count: (n) => `${n} runs`, no_runs: "No AI Recon runs yet.",
      to_list: "← Mission log", stop: "Stop", stop_force: "Abort now", stopping: "stop requested…",
      st: { running: "running", done: "done", partial: "partial", canceled: "canceled", error: "error" },
      g_budget: "Budget", g_time: "Time", g_hosts: "Hosts", g_find: "Findings",
      alive: "alive", scanned: "scanned", of: "/", min: "min", crit: "critical",
      graph: "Exploration graph", graph_meta: (g, t, f) => `${g} goals · ${t} steps · ${f} conclusions`,
      lg_core: "run", lg_goal: "goal", lg_tool: "tool call", lg_find: "conclusion",
      feed: "Live feed", report: "AI report", report_wait: "The report is written at the end of the run…",
      report_none: "No report for this run.",
      diff: "Changes since the previous run", diff_none: "Nothing changed since the previous run.",
      new_hosts: "New hosts", gone_hosts: "Gone hosts", changed: "Changed",
      links_inv: "Inventory in the classic view", links_graph: "Relationship graph", links_rep: "Detailed report",
      foot: "Authorized targets only · runs cost money",
      k: { goal: "GOAL", tool: "TOOL", note: "AI", find: "FINDING", done: "DONE", stop: "STOP", ref: "REFUSED", sum: "REPORT" },
      err: "Error", seeds_none: "Give at least one domain or public IP.",
    },
  };
  let lang = (typeof LANG !== "undefined" && L[LANG]) ? LANG : "en";
  const T = () => L[lang];

  // ------------------------------------------------------------------ segédek
  async function api(path, opts) {
    const r = await fetch(path, Object.assign({ headers: { Accept: "application/json", "Content-Type": "application/json" } }, opts || {}));
    let body = null;
    try { body = await r.json(); } catch (e) { /* nincs törzs */ }
    if (!r.ok) throw new Error((body && body.detail) || ("HTTP " + r.status));
    return body;
  }
  const usd = (v) => "$" + (Number(v) || 0).toFixed(2);
  const mmss = (s) => { s = Math.max(0, Math.round(s)); return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`; };
  const when = (ts) => ts ? new Date(ts * 1000).toLocaleString(lang === "hu" ? "hu-HU" : "en-GB", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "";
  function svg(tag, attrs, parent) {
    const e = document.createElementNS(SVGNS, tag);
    for (const k in attrs || {}) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }
  const state = (st) => `<span class="state ${esc(st)}">${esc(T().st[st] || st)}</span>`;

  // ------------------------------------------------------------------ statikus szövegek
  function applyLang() {
    const t = T();
    document.documentElement.lang = lang;
    document.title = "AI Recon · domain-recon";       // az i18n.js setLang() a klasszikus címet írná be
    const set = (id, v) => { const e = document.getElementById(id); if (e) e.textContent = v; };
    set("kicker", t.kicker); set("lead", t.lead); set("back", t.back);
    set("t_launch", t.launch); set("t_launch_sub", t.launch_sub); set("t_seeds", t.seeds); set("t_seeds_hint", t.seeds_hint);
    set("t_budget", t.budget); set("t_minutes", t.minutes); set("t_depth", t.depth); set("t_depth_hint", t.depth_hint);
    set("t_privacy", t.privacy); set("t_anon", t.anon); set("t_anon_hint", t.anon_hint); set("t_authz", t.authz);
    set("t_go", t.go); set("t_est", t.est); set("nokey", t.nokey); set("t_runs", t.runs); set("t_foot", t.foot);
    set("to-list", t.to_list); set("t_graph", t.graph); set("t_feed", t.feed); set("t_report", t.report); set("t_diff", t.diff);
    document.querySelectorAll(".ai-langs button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.lang === lang)));
    renderHeroChips();
    updateSliders();
  }

  function wireChrome() {
    document.querySelectorAll(".ai-langs button").forEach((b) => b.addEventListener("click", () => {
      lang = b.dataset.lang === "hu" ? "hu" : "en";
      try { if (typeof setLang === "function") setLang(lang); } catch (e) { /* no-op */ }
      applyLang();
      route(true);
    }));
    $("#theme").addEventListener("click", () => {
      const r = document.documentElement, nx = r.dataset.theme === "dark" ? "light" : "dark";
      r.dataset.theme = nx;
      try { localStorage.setItem("theme", nx); } catch (e) { /* privát mód */ }
    });
    fetch("/api/version").then((r) => r.json()).then((v) => { $("#ver").textContent = "v" + v.version; }).catch(() => {});
  }

  // ------------------------------------------------------------------ lista-nézet
  let status = { available: false, running: [] };
  function renderHeroChips() {
    const t = T();
    $("#herochips").innerHTML =
      `<span class="chip">${t.chip_model} <b>claude-opus-5-5</b></span>` +
      `<span class="chip">12 <b>${t.chip_tools}</b></span>` +
      `<span class="chip"><b>⛨</b> ${t.chip_scope}</span>`;
  }
  function updateSliders() {
    $("#budget_v").textContent = usd($("#budget").value);
    $("#minutes_v").textContent = `${$("#minutes").value} ${T().min}`;
    canGo();
  }
  function canGo() {
    const ok = status.available && !status.running.length && $("#authorized").checked && $("#seeds").value.trim().length > 0;
    $("#go").disabled = !ok;
  }
  function wireLaunch() {
    ["budget", "minutes"].forEach((id) => $("#" + id).addEventListener("input", updateSliders));
    $("#seeds").addEventListener("input", canGo);
    $("#authorized").addEventListener("change", canGo);
    $("#depth").addEventListener("click", (ev) => {
      const b = ev.target.closest("button");
      if (!b) return;
      $("#depth").querySelectorAll("button").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
    });
    $("#go").addEventListener("click", async () => {
      const err = $("#err");
      err.classList.add("hide");
      const depth = Number(($("#depth button[aria-pressed=true]") || {}).dataset?.v || 3);
      $("#go").disabled = true;
      try {
        const r = await api("/api/ai/run", { method: "POST", body: JSON.stringify({
          seeds: $("#seeds").value, budget: Number($("#budget").value), minutes: Number($("#minutes").value),
          max_depth: depth, anon: $("#anon").checked, authorized: $("#authorized").checked }) });
        location.hash = r.id;
      } catch (e) {
        err.textContent = `${T().err}: ${e.message}`;
        err.classList.remove("hide");
        canGo();
      }
    });
  }

  function blips(runs) {
    const g = $("#blips");
    g.innerHTML = "";
    runs.slice(0, 14).forEach((r, i) => {
      const a = (i * 137.5) * Math.PI / 180, rad = 22 + (i * 23) % 70;
      const c = svg("circle", { cx: 100 + rad * Math.cos(a), cy: 100 + rad * Math.sin(a), r: r.critical ? 3.6 : 2.6,
        class: "blip" + (r.critical ? " crit" : r.status === "running" ? "" : r.status === "error" ? " high" : "") }, g);
      c.style.animationDelay = `${(i * 0.37) % 2.6}s`;
    });
  }

  async function showList() {
    $("#v-list").classList.remove("hide");
    $("#v-run").classList.add("hide");
    try { status = await api("/api/ai/status"); } catch (e) { status = { available: false, running: [] }; }
    $("#nokey").classList.toggle("hide", !!status.available);
    canGo();
    let runs = [];
    try { runs = await api("/api/ai/runs"); } catch (e) { /* üres */ }
    $("#runs_count").textContent = T().runs_count(runs.length);
    blips(runs);
    const box = $("#runs");
    if (!runs.length) { box.innerHTML = `<div class="empty">${esc(T().no_runs)}</div>`; return; }
    box.innerHTML = runs.map((r) => {
      const frac = Math.min(1, (r.spent_usd || 0) / (r.budget_usd || 1));
      const crit = r.critical ? `<span class="crit-badge">${r.critical} ${esc(T().crit).toUpperCase()}</span>` : "";
      return `<a class="run${r.critical ? " has-crit" : ""}" href="#${esc(r.id)}">
        <div class="r1"><span class="seeds">${esc((r.seeds || []).join(", "))}</span>${state(r.status)}</div>
        <div class="bar"><i style="width:${(frac * 100).toFixed(1)}%"></i></div>
        <div class="meta"><span>${esc(when(r.started))}</span><span>${usd(r.spent_usd)} / ${usd(r.budget_usd)}</span></div>
        ${crit ? `<div>${crit}</div>` : ""}</a>`;
    }).join("");
    if (status.running.length) setTimeout(() => { if (!currentRun) showList(); }, 6000);
  }

  // ------------------------------------------------------------------ futás-nézet
  let currentRun = null, lastEv = 0, timer = null, run = null, scan = null, tick = 0, graphData = null, seenNodes = new Set();

  function gaugeHtml(id, label) {
    return `<div class="panel gauge" id="g-${id}"><svg viewBox="0 0 80 80" aria-hidden="true"><circle cx="40" cy="40" r="32" class="g-bg"/><circle cx="40" cy="40" r="32" class="g-fg" stroke-dasharray="0 201"/></svg>
      <div><div class="g-lbl">${esc(label)}</div><div class="g-val">—</div><div class="g-sub"></div></div></div>`;
  }
  function setGauge(id, frac, val, sub, cls) {
    const g = document.getElementById("g-" + id);
    if (!g) return;
    const c = 2 * Math.PI * 32, fg = g.querySelector(".g-fg");
    fg.setAttribute("stroke-dasharray", `${(Math.max(0, Math.min(1, frac)) * c).toFixed(1)} ${c.toFixed(1)}`);
    fg.setAttribute("class", "g-fg" + (cls ? " " + cls : ""));
    g.querySelector(".g-val").textContent = val;
    const s = g.querySelector(".g-sub");
    if (typeof sub === "string") s.textContent = sub; else { s.innerHTML = ""; if (sub) s.appendChild(sub); }
  }

  async function showRun(id) {
    const first = currentRun !== id;
    currentRun = id;
    $("#v-list").classList.add("hide");
    $("#v-run").classList.remove("hide");
    if (first) {
      lastEv = 0; tick = 0; graphData = null; seenNodes = new Set(); scan = null;
      $("#feed").innerHTML = "";
      $("#summary").innerHTML = "";
      $("#xg").innerHTML = "";
      const t = T();
      $("#gauges").innerHTML = gaugeHtml("budget", t.g_budget) + gaugeHtml("time", t.g_time) + gaugeHtml("hosts", t.g_hosts) + gaugeHtml("find", t.g_find);
      $("#legend").innerHTML = `<span><i style="background:var(--ai-accent)"></i>${esc(t.lg_core)} / ${esc(t.lg_goal)}</span>` +
        `<span><i style="background:var(--ai-accent-2)"></i>${esc(t.lg_tool)}</span>` +
        `<span><i style="background:var(--ai-crit)"></i>${esc(t.lg_find)}</span>`;
      window.scrollTo(0, 0);
    }
    await poll();
  }

  async function poll() {
    clearTimeout(timer);
    const id = currentRun;
    if (!id) return;
    try {
      run = await api("/api/ai/run/" + id);
      const evs = await api(`/api/ai/run/${id}/events?after=${lastEv}`);
      if (id !== currentRun) return;
      evs.forEach(addFeed);
      if (evs.length) lastEv = evs[evs.length - 1].id;
      if (!scan || tick % 3 === 0 || !run.live) {
        try { scan = await api("/api/scan/" + id); } catch (e) { /* még nincs */ }
      }
      if (evs.length || !graphData) {
        graphData = await api(`/api/ai/run/${id}/graph`);
        drawGraph(graphData, run.live);
      }
      renderRunHead();
      renderGauges();
      renderReport();
      tick++;
    } catch (e) {
      $("#feed").insertAdjacentHTML("beforeend", `<div class="fl"><span class="ts">—</span><span class="k k-ref">${esc(T().err)}</span><span class="x">${esc(e.message)}</span></div>`);
    }
    if (run && run.live && currentRun === id) timer = setTimeout(poll, 2500);
    else setCursor(false);
  }

  function renderRunHead() {
    const t = T();
    $("#rh-id").textContent = run.id + " · " + when(run.started);
    $("#rh-seeds").textContent = (run.seeds || []).join(", ");
    const o = run.opts || {};
    $("#rh-chips").innerHTML = `<span class="chip">${esc(t.chip_model)} <b>${esc(run.model)}</b></span>` +
      `<span class="chip">${esc(t.depth)} <b>${esc(o.max_depth)}</b></span>` +
      `<span class="chip">${esc(t.privacy)} <b>${o.anon ? "anon" : "—"}</b></span>` +
      (run.critical ? `<span class="crit-badge">${run.critical} ${esc(t.crit).toUpperCase()}</span>` : "");
    $("#rh-state").outerHTML = `<span class="state ${esc(run.status)}" id="rh-state">${esc(t.st[run.status] || run.status)}</span>`;
    const stop = $("#stop");
    stop.classList.toggle("hide", !run.live);
    if (run.live && !stop.dataset.mode) stop.textContent = t.stop;
    $("#live").classList.toggle("hide", !run.live);
    const links = `<a class="ai-btn ghost" href="/#${esc(run.id)}">${esc(t.links_inv)}</a>` +
      `<a class="ai-btn ghost" href="/graph#${esc(run.id)}">${esc(t.links_graph)}</a>` +
      `<a class="ai-btn ghost" href="/report?id=${esc(run.id)}&lang=${lang}">${esc(t.links_rep)}</a>`;
    $("#links").innerHTML = links;
  }

  function renderGauges() {
    const t = T(), o = run.opts || {};
    const bf = (run.spent_usd || 0) / (run.budget_usd || 1);
    setGauge("budget", bf, usd(run.spent_usd), `${t.of} ${usd(run.budget_usd)}`, bf > .9 ? "bad" : bf > .75 ? "warn" : "");
    const end = run.finished || Date.now() / 1000, el = end - run.started, lim = (o.minutes || 1) * 60;
    setGauge("time", el / lim, mmss(el), `${t.of} ${o.minutes} ${t.min}`, el / lim > .85 ? "warn" : "");
    const hosts = (scan && scan.hosts) || [];
    const alive = hosts.filter((h) => h.alive).length, scanned = hosts.filter((h) => h.scanned).length;
    setGauge("hosts", hosts.length ? scanned / hosts.length : 0, String(hosts.length), `${alive} ${t.alive} · ${scanned} ${t.scanned}`);
    const sev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    hosts.forEach((h) => ["vuln", "cve", "svc"].forEach((k) => (h[k] || []).forEach((f) => { if (sev[f.severity] != null) sev[f.severity]++; })));
    (graphData ? graphData.nodes : []).filter((n) => n.kind === "finding").forEach((n) => { if (sev[n.severity] != null) sev[n.severity]++; });
    const tot = Object.values(sev).reduce((a, b) => a + b, 0);
    const bar = document.createElement("div");
    bar.className = "sevbar";
    [["critical", "--ai-crit"], ["high", "--ai-high"], ["medium", "--ai-med"], ["low", "--ai-low"], ["info", "--ai-info"]].forEach(([k, v]) => {
      if (!sev[k]) return;
      const i = document.createElement("i");
      i.style.width = (sev[k] / tot * 100) + "%";
      i.style.background = `var(${v})`;
      i.title = `${k}: ${sev[k]}`;
      bar.appendChild(i);
    });
    const wrap = document.createElement("div");
    wrap.textContent = `${sev.critical} ${t.crit} · ${sev.high} high`;
    wrap.appendChild(bar);
    setGauge("find", tot ? (sev.critical + sev.high) / tot : 0, String(tot), wrap, sev.critical ? "bad" : sev.high ? "warn" : "");
  }

  // ---- élő napló ----
  function setCursor(on) {
    const c = $("#feed .cursor");
    if (c) c.remove();
    if (on) $("#feed").insertAdjacentHTML("beforeend", `<span class="cursor"></span>`);
  }
  function addFeed(e) {
    const t = T(), p = e.payload || {};
    const ts = run ? mmss(e.ts - run.started) : "";
    let k = null, cls = "", x = "";
    switch (e.kind) {
      case "goal": k = t.k.goal; cls = "k-goal"; x = `#${p.goal_id} ${esc(p.text)}`; break;
      case "goal_closed": k = t.k.done; cls = "k-done"; x = `#${p.goal_id} ${esc(p.result)}`; break;
      case "tool_call": {
        k = t.k.tool; cls = "k-tool";
        const res = p.result || {};
        const brief = Object.entries(res).map(([a, b]) => `${a}: ${typeof b === "object" ? JSON.stringify(b) : b}`).join(" · ");
        x = `<b>${esc(p.tool)}</b> — ${esc(p.intent)}${brief ? `<small>${esc(brief)}</small>` : ""}`;
        break;
      }
      case "note": k = t.k.note; cls = "k-note"; x = esc(p.text); break;
      case "finding": k = t.k.find; cls = "k-find k-" + esc(p.severity); x = `[${esc(p.severity)}] <b>${esc(p.host)}</b> — ${esc(p.title)}`; break;
      case "refusal": k = t.k.ref; cls = "k-ref"; x = esc(p.category || "refusal"); break;
      case "stop": k = t.k.stop; cls = "k-stop"; x = esc(p.reason); break;
      case "summary": k = t.k.sum; cls = "k-done"; x = "✓"; break;
      default: return;   // cost: a mérő mutatja
    }
    const feed = $("#feed");
    setCursor(false);
    feed.insertAdjacentHTML("beforeend", `<div class="fl"><span class="ts">${ts}</span><span class="k ${cls}">${esc(k)}</span><span class="x">${x}</span></div>`);
    if (run && run.live) setCursor(true);
    feed.scrollTop = feed.scrollHeight;
  }

  // ---- riport + diff ----
  function md(src) {
    const inl = (s) => esc(s).replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>").replace(/`([^`]+)`/g, "<code>$1</code>")
      .replace(/\b(CRITICAL|HIGH)\b/g, (m) => `<span class="sev-${m.toLowerCase()}">${m}</span>`);
    const out = [];
    let list = null;
    const close = () => { if (list) { out.push(`</${list}>`); list = null; } };
    String(src || "").split(/\r?\n/).forEach((line) => {
      const h = line.match(/^(#{1,4})\s+(.*)$/), ul = line.match(/^\s*[-*]\s+(.*)$/), ol = line.match(/^\s*\d+[.)]\s+(.*)$/);
      if (h) { close(); const n = Math.min(3, h[1].length); out.push(`<h${n}>${inl(h[2])}</h${n}>`); }
      else if (ul) { if (list !== "ul") { close(); out.push("<ul>"); list = "ul"; } out.push(`<li>${inl(ul[1])}</li>`); }
      else if (ol) { if (list !== "ol") { close(); out.push("<ol>"); list = "ol"; } out.push(`<li>${inl(ol[1])}</li>`); }
      else if (!line.trim()) { close(); }
      else { close(); out.push(`<p>${inl(line)}</p>`); }
    });
    close();
    return out.join("");
  }
  function renderReport() {
    const t = T(), box = $("#summary");
    if (run.summary) {
      if (box.dataset.for !== run.id + run.status) { box.innerHTML = md(run.summary); box.dataset.for = run.id + run.status; }
      $("#report_meta").textContent = (run.finished ? when(run.finished) : "") + " · EN";
    } else {
      box.dataset.for = "";
      box.innerHTML = run.live ? `<div class="wait"><span class="spin"></span>${esc(t.report_wait)}</div>` : `<div class="empty">${esc(t.report_none)}</div>`;
    }
    const d = run.diff, dp = $("#diff-panel");
    dp.classList.toggle("hide", !d);
    if (!d) return;
    $("#diff_meta").textContent = run.prev_run || "";
    if (d.empty) { $("#diff").innerHTML = `<div class="empty">${esc(t.diff_none)}</div>`; return; }
    const li = (arr, c) => arr.map((x) => `<li class="${c}">${c === "plus" ? "+" : "−"} ${esc(x)}</li>`).join("");
    let html = "";
    if (d.new_hosts.length) html += `<div class="dbox"><h3>${esc(t.new_hosts)}</h3><ul>${li(d.new_hosts, "plus")}</ul></div>`;
    if (d.gone_hosts.length) html += `<div class="dbox"><h3>${esc(t.gone_hosts)}</h3><ul>${li(d.gone_hosts, "minus")}</ul></div>`;
    Object.entries(d.changed || {}).forEach(([h, ch]) => {
      const rows = [];
      (ch.ports_opened || []).forEach((p) => rows.push(`<li class="plus">+ port ${esc(p)}</li>`));
      (ch.ports_closed || []).forEach((p) => rows.push(`<li class="minus">− port ${esc(p)}</li>`));
      (ch.findings_new || []).forEach((f) => rows.push(`<li class="plus">+ ${esc(f)}</li>`));
      (ch.findings_resolved || []).forEach((f) => rows.push(`<li class="minus">− ${esc(f)}</li>`));
      html += `<div class="dbox"><h3>${esc(h)}</h3><ul>${rows.join("")}</ul></div>`;
    });
    $("#diff").innerHTML = html;
  }

  // ---- sugaras felderítési gráf ----
  function drawGraph(g, live) {
    const t = T(), s = $("#xg");
    s.innerHTML = "";
    const nodes = new Map(g.nodes.map((n) => [n.id, Object.assign({ kids: [] }, n)]));
    const parent = new Map();
    g.edges.forEach((e) => { if (nodes.has(e.from) && nodes.has(e.to)) { nodes.get(e.from).kids.push(nodes.get(e.to)); parent.set(e.to, e.from); } });
    const roots = [...nodes.values()].filter((n) => !parent.has(n.id));
    const core = { id: "core", kind: "core", kids: roots };
    const leaves = (n) => n._l || (n._l = n.kids.length ? n.kids.reduce((a, k) => a + leaves(k), 0) : 1);
    const RAD = [0, 120, 215, 295, 355];
    const C = 400;
    const place = (n, a0, a1, d) => {
      n._a = (a0 + a1) / 2; n._d = d;
      const r = RAD[Math.min(d, RAD.length - 1)];
      n._x = C + r * Math.cos(n._a); n._y = C + r * Math.sin(n._a);
      let a = a0;
      n.kids.forEach((k) => { const span = (a1 - a0) * leaves(k) / leaves(n); place(k, a, a + span, d + 1); a += span; });
    };
    place(core, -Math.PI / 2, Math.PI * 1.5, 0);
    core._x = C; core._y = C;
    // háttér: halo, sugárirányú rács, skála-osztások, forgó pályák
    const defs = svg("defs", {}, s), rg = svg("radialGradient", { id: "xg-halo", cx: "50%", cy: "50%", r: "50%" }, defs);
    svg("stop", { offset: "0", "stop-color": "var(--ai-accent)", "stop-opacity": ".18" }, rg);
    svg("stop", { offset: "1", "stop-color": "var(--ai-accent)", "stop-opacity": "0" }, rg);
    svg("circle", { cx: C, cy: C, r: 380, class: "xg-halo" }, s);
    for (let i = 0; i < 24; i++) {
      const a = Math.PI * 2 * i / 24, c = Math.cos(a), sn = Math.sin(a);
      svg("line", { x1: C + 60 * c, y1: C + 60 * sn, x2: C + 372 * c, y2: C + 372 * sn, class: "xg-spoke" }, s);
    }
    for (let i = 0; i < 120; i++) {
      const a = Math.PI * 2 * i / 120, c = Math.cos(a), sn = Math.sin(a), l = i % 10 ? 6 : 14;
      svg("line", { x1: C + 386 * c, y1: C + 386 * sn, x2: C + (386 - l) * c, y2: C + (386 - l) * sn, class: "xg-tick" }, s);
    }
    RAD.slice(1).forEach((r) => svg("circle", { cx: C, cy: C, r, class: "xg-ring" }, s));
    svg("circle", { cx: C, cy: C, r: 392, class: "xg-orbit" }, s);
    svg("circle", { cx: C, cy: C, r: 160, class: "xg-orbit rev" }, s);
    const edgeG = svg("g", {}, s), nodeG = svg("g", {}, s), lblG = svg("g", {}, s);
    const all = [];
    const walk = (n) => { all.push(n); n.kids.forEach(walk); };
    walk(core);
    const newest = g.nodes.length ? Math.max(...g.nodes.map((n) => n.id)) : -1;
    all.forEach((n) => n.kids.forEach((k) => {
      const mx = (n._x + k._x) / 2 + (C - (n._x + k._x) / 2) * 0.18, my = (n._y + k._y) / 2 + (C - (n._y + k._y) / 2) * 0.18;
      svg("path", { d: `M${n._x.toFixed(1)} ${n._y.toFixed(1)} Q${mx.toFixed(1)} ${my.toFixed(1)} ${k._x.toFixed(1)} ${k._y.toFixed(1)}`,
        class: "xg-edge" + (live && k.id === newest ? " new" : "") }, edgeG);
    }));
    all.forEach((n) => {
      const grp = svg("g", { class: "xg-node" + (n.kind !== "core" && !seenNodes.has(n.id) && seenNodes.size ? " fresh" : "") }, nodeG);
      if (n.kind === "core") {
        if (live) svg("circle", { cx: C, cy: C, r: 34, class: "xg-core-pulse" }, grp);
        svg("circle", { cx: C, cy: C, r: 34, class: "n-core" }, grp);
        const tx = svg("text", { x: C, y: C, class: "n-core-t" }, grp); tx.textContent = "AI";
        return;
      }
      seenNodes.add(n.id);
      if (n.kind === "goal") {
        const r = 11, pts = [0, 1, 2, 3, 4, 5].map((i) => { const a = Math.PI / 3 * i + Math.PI / 6; return `${(n._x + r * Math.cos(a)).toFixed(1)},${(n._y + r * Math.sin(a)).toFixed(1)}`; }).join(" ");
        svg("polygon", { points: pts, class: "n-goal" + (n.status === "closed" ? " closed" : "") }, grp);
        const txt = n.label.length > 26 ? n.label.slice(0, 25) + "…" : n.label;
        const right = n._x >= C;
        const lb = svg("text", { x: (n._x + (right ? 16 : -16)).toFixed(1), y: (n._y + 4).toFixed(1), class: "xg-lbl", "text-anchor": right ? "start" : "end" }, lblG);
        lb.textContent = txt;
      } else if (n.kind === "tool_call") {
        svg("circle", { cx: n._x, cy: n._y, r: 6, class: "n-tool" + (n.error ? " err" : "") }, grp);
      } else if (n.kind === "finding") {
        svg("circle", { cx: n._x, cy: n._y, r: n.severity === "critical" ? 11 : 9, class: "n-find " + (n.severity || "info") }, grp);
      }
      grp.addEventListener("mouseenter", () => showTip(n));
      grp.addEventListener("mouseleave", hideTip);
      grp.addEventListener("click", () => showTip(n));
    });
    const c = (k) => g.nodes.filter((n) => n.kind === k).length;
    $("#graph_meta").textContent = t.graph_meta(c("goal"), c("tool_call"), c("finding"));
  }
  function showTip(n) {
    const tip = $("#xtip"), s = $("#xg"), box = s.getBoundingClientRect(), k = box.width / 800;
    const kind = { goal: T().lg_goal, tool_call: T().lg_tool, finding: `${T().lg_find} · ${n.severity}` }[n.kind] || n.kind;
    tip.innerHTML = `<b>${esc(kind)}</b>${esc(n.label)}${n.detail ? `<div class="hint">${esc(n.detail)}</div>` : ""}${n.result ? `<div class="hint">✓ ${esc(n.result)}</div>` : ""}`;
    tip.classList.remove("hide");
    const x = n._x * k, y = n._y * k;
    tip.style.left = Math.min(Math.max(8, x + 14), box.width - tip.offsetWidth - 8) + "px";
    tip.style.top = Math.min(Math.max(8, y + 14), box.height - tip.offsetHeight - 8) + "px";
  }
  function hideTip() { $("#xtip").classList.add("hide"); }

  function wireRun() {
    $("#to-list").addEventListener("click", () => { location.hash = ""; });
    $("#stop").addEventListener("click", async () => {
      const b = $("#stop"), force = b.dataset.mode === "graceful";
      b.disabled = true;
      try {
        const r = await api(`/api/ai/run/${currentRun}/stop${force ? "?force=true" : ""}`, { method: "POST" });
        b.dataset.mode = r.mode;
        b.textContent = r.mode === "graceful" ? T().stop_force : T().stopping;
      } catch (e) { b.textContent = e.message; }
      b.disabled = false;
      poll();
    });
  }

  // ------------------------------------------------------------------ útválasztás
  function route(langChanged) {
    const h = (location.hash || "").replace(/^#/, "");
    if (RUN_RE.test(h)) {
      if (langChanged && currentRun === h) { currentRun = null; }
      showRun(h);
    } else {
      currentRun = null;
      clearTimeout(timer);
      showList();
    }
  }

  wireChrome();
  wireLaunch();
  wireRun();
  applyLang();
  window.addEventListener("hashchange", () => route(false));
  route(false);
})();
