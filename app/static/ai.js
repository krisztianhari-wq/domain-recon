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
      started_by: "indította", chip_model: "modell", chip_tools: "eszköz", chip_scope: "CDN/felhő portscan tiltva",
      sp_none: "még nincs futás", sp_live: "élő futás", sp_last: "legutóbbi futás",
      sp_nums: (h, a, s, f) => `${h} host · ${a} él · ${s} szkennelt · ${f} lelet`,
      sp_leg: ["talált", "él", "szkennelt", "lelet", "CDN/felhő"], sp_depth: "mélység",
      model: "Modell", price_half: "½ ár",
      model_hint: { "claude-opus-5-5": "A legerősebb következtetés (támadási útvonalak). Tapasztalat: egy domain ~0,2–0,3 USD.",
                    "claude-sonnet-5-5": "Kb. fele ár, a legtöbb felderítéshez elég. Több kategóriában utasíthat el, és gyengébben köthet össze tényeket." },
      launch: "Indító konzol", launch_sub: "mission parameters",
      seeds: "Célpontok", seeds_hint: "Domain vagy nyilvános IP, szóközzel / vesszővel elválasztva (max. 10).",
      budget: "Keret", minutes: "Időkeret", auto: "Auto", auto_t: "auto: a leltár méretéhez igazodik (30–90 perc)", depth: "Bővítési mélység",
      depth_hint: "Hány lépésre távolodhat el a megadott céloktól.",
      privacy: "Adatvédelem", anon: "Anonimizálás az LLM felé", anon_hint: "A szervezet domainje és IP-címei helyőrzőt kapnak.",
      authz: "Kijelentem, hogy írásos engedélyem van a célpontok és a hozzájuk tartozó infrastruktúra vizsgálatára.",
      clean: "Tiszta futás: ne vegyen át hostokat, következtetéseket és diff-alapot a korábbi futásokból (a friss felderítés lefut).", clean_chip: "tiszta futás",
      dnsudp: "Opcionális, jogilag érzékeny: aktív DNS- (AXFR, nyílt rekurzió) és UDP-próbák (IKEv2/NTP) az ellenőrzött (active_allowed) hostokon. Csak kifejezett írásos engedéllyel.",
      go: "Indítás", est: "Tapasztalat: egy domain ~0,2–0,3 USD, 8–10 perc.",
      nokey: "A szerveren nincs beállítva Anthropic API-kulcs, ezért futás nem indítható.",
      busy: "Már fut egy AI Recon. Várd meg, vagy állítsd le.",
      runs: "Küldetésnapló", runs_count: (n) => `${n} futás`, no_runs: "Még nem volt AI Recon futás.",
      r_hide: "Elrejtés", r_unhide: "Visszahozás", r_del: "Törlés",
      r_show_hidden: (n) => `Rejtettek mutatása (${n})`, r_hide_hidden: "Rejtettek elrejtése",
      r_del_confirm: (s, id) => `Véglegesen törlöd ezt a futást?\n\n${s} (${id})\n\nA futás, a naplója és a leltára törlődik. Nem vonható vissza.`,
      to_list: "← Küldetésnapló", stop: "Leállítás", stop_force: "Azonnali megszakítás", stopping: "leállítás kérve…",
      st: { running: "fut", done: "kész", partial: "részleges", canceled: "megszakítva", error: "hiba" },
      g_budget: "Keret", g_time: "Idő", g_hosts: "Hostok", g_find: "Találatok",
      alive: "él", scanned: "szkennelve", of: "/", min: "perc", crit: "kritikus",
      graph: "Felderítési folyamat", graph_meta: (g, t, f) => `${g} cél · ${t} lépés · ${f} következtetés`,
      lg_core: "futás", lg_goal: "cél", lg_tool: "eszközhívás", lg_find: "következtetés",
      feed: "Élő napló", report: "AI riport", report_wait: "A riport a futás végén készül el…",
      report_none: "Ehhez a futáshoz nincs riport.",
      late_report: "Riport készítése az eddigi adatokból", late_note: "A futás megszakadt, mielőtt megírta volna a riportot. Az addig gyűjtött adatokból egy hívással elkészíthető (kb. 0,3–1 USD).",
      not_rescanned: "Most nem lett újraszkennelve (nincs mihez hasonlítani)",
      cov: "Lefedettség", cov_none: "Nincs hiányzó ellenőrzés.", cov_gaps: "Rések",
      cov_c: { resolve: "feloldás", portscan: "portscan", fingerprint: "ujjlenyomat", cve: "CVE", exposed_tools: "kitett eszköz", content_discovery: "tartalom", supply_chain: "ellátási lánc", tls_pq: "TLS/PQ", posture: "posture" },
      cov_s: { done: "kész", error: "hiba", skipped_rule: "szabály miatt kihagyva", skipped_budget: "keret miatt kihagyva", n_a: "nem értelmezett", pending: "függőben", not_run: "nem futott" },
      diff: "Változás az előző futáshoz", diff_none: "Nincs változás az előző futáshoz képest.",
      new_hosts: "Új hostok", gone_hosts: "Eltűnt hostok", changed: "Változott",
      links_inv: "Leltár a klasszikus nézetben", links_graph: "Kapcsolati gráf", links_rep: "Részletes riport", links_ai: "AI-riport", links_ai_pdf: "AI-riport PDF",
      foot: "Csak engedélyezett célpontra · a futás költséggel jár",
      k: { goal: "CÉL", tool: "ESZKÖZ", note: "AI", find: "LELET", done: "KÉSZ", stop: "STOP", ref: "ELUTASÍTVA", sum: "RIPORT", deleg: "ALAGENS", dec: "DÖNTÉS" },
      f_all: "Mind", f_dec: "Döntések", next: "következik",
      findings: "Leletek", f_ai: "AI-következtetés", f_scan: "szkenner", f_hint: "Kattints a részletekért", f_none: "Nincs lelet.",
      f_open: "Leletek megnyitása",
      crew: (n, w) => `${n} ügynök · ${w} dolgozik`, lead: "TERVEZŐ", ag_st: { working: "dolgozik", thinking: "gondolkodik", done: "kész", error: "hiba" },
      now: "Most", last: "Utoljára", report_w: "Jelentés", ag_tools: "hívás", ag_finds: "lelet", ag_goals: "cél nyitva / kész", hosts_n: "host",
      dd_ok: "kész", dd_err: "hiba",
      lg_sub: "alagens",
      err: "Hiba", seeds_none: "Adj meg legalább egy domaint vagy nyilvános IP-t.",
    },
    en: {
      kicker: "Autonomous reconnaissance · LLM agent", back: "← Recon",
      lead: "Give it the targets and a budget; the agent decides on its own what to look at next: it discovers, scans, checks, follows leads, and writes an English report at the end. It can only call the built-in, GET-based checks, and the scope is enforced in code.",
      started_by: "started by", chip_model: "model", chip_tools: "tools", chip_scope: "no port scans of CDN/cloud",
      sp_none: "no runs yet", sp_live: "live run", sp_last: "latest run",
      sp_nums: (h, a, s, f) => `${h} hosts · ${a} alive · ${s} scanned · ${f} findings`,
      sp_leg: ["found", "alive", "scanned", "finding", "CDN/cloud"], sp_depth: "depth",
      model: "Model", price_half: "½ price",
      model_hint: { "claude-opus-5-5": "Strongest reasoning (attack paths). Observed: one domain ~0.2–0.3 USD.",
                    "claude-sonnet-5-5": "About half the price, enough for most recon. Refuses in more categories and may connect facts less deeply." },
      launch: "Launch console", launch_sub: "mission parameters",
      seeds: "Targets", seeds_hint: "Domains or public IPs, separated by spaces / commas (max 10).",
      budget: "Budget", minutes: "Time limit", auto: "Auto", auto_t: "auto: follows the inventory size (30–90 min)", depth: "Expansion depth",
      depth_hint: "How many steps it may move away from the targets.",
      privacy: "Privacy", anon: "Anonymize towards the LLM", anon_hint: "The organization's domains and IPs are replaced by placeholders.",
      authz: "I confirm I have written authorization to assess these targets and the infrastructure related to them.",
      clean: "Clean run: do not carry over hosts, conclusions or a diff baseline from earlier runs (fresh discovery still runs).", clean_chip: "clean run",
      dnsudp: "Optional, legally sensitive: active DNS (AXFR, open recursion) and UDP probes (IKEv2/NTP) on confirmed (active_allowed) hosts only. Needs explicit written authorization.",
      go: "Launch", est: "Observed: one domain ~0.2–0.3 USD, 8–10 minutes.",
      nokey: "No Anthropic API key is configured on the server, so a run cannot be started.",
      busy: "An AI Recon run is already in progress. Wait for it or stop it.",
      runs: "Mission log", runs_count: (n) => `${n} runs`, no_runs: "No AI Recon runs yet.",
      r_hide: "Hide", r_unhide: "Unhide", r_del: "Delete",
      r_show_hidden: (n) => `Show hidden (${n})`, r_hide_hidden: "Hide hidden",
      r_del_confirm: (s, id) => `Delete this run permanently?\n\n${s} (${id})\n\nThe run, its log and its inventory are deleted. This cannot be undone.`,
      to_list: "← Mission log", stop: "Stop", stop_force: "Abort now", stopping: "stop requested…",
      st: { running: "running", done: "done", partial: "partial", canceled: "canceled", error: "error" },
      g_budget: "Budget", g_time: "Time", g_hosts: "Hosts", g_find: "Findings",
      alive: "alive", scanned: "scanned", of: "/", min: "min", crit: "critical",
      graph: "Investigation flow", graph_meta: (g, t, f) => `${g} goals · ${t} steps · ${f} conclusions`,
      lg_core: "run", lg_goal: "goal", lg_tool: "tool call", lg_find: "conclusion",
      feed: "Live feed", report: "AI report", report_wait: "The report is written at the end of the run…",
      report_none: "No report for this run.",
      late_report: "Write the report from the data collected", late_note: "The run was interrupted before it wrote its report. One call can write it from the data collected so far (about $0.3–1).",
      not_rescanned: "Not re-scanned this time (nothing to compare)",
      cov: "Coverage", cov_none: "No missing checks.", cov_gaps: "Gaps",
      cov_c: { resolve: "resolve", portscan: "port scan", fingerprint: "fingerprint", cve: "CVE", exposed_tools: "exposed tools", content_discovery: "content", supply_chain: "supply chain", tls_pq: "TLS/PQ", posture: "posture" },
      cov_s: { done: "done", error: "error", skipped_rule: "skipped (rule)", skipped_budget: "skipped (budget)", n_a: "n/a", pending: "pending", not_run: "not run" },
      diff: "Changes since the previous run", diff_none: "Nothing changed since the previous run.",
      new_hosts: "New hosts", gone_hosts: "Gone hosts", changed: "Changed",
      links_inv: "Inventory in the classic view", links_graph: "Relationship graph", links_rep: "Detailed report", links_ai: "AI report", links_ai_pdf: "AI report PDF",
      foot: "Authorized targets only · runs cost money",
      k: { goal: "GOAL", tool: "TOOL", note: "AI", find: "FINDING", done: "DONE", stop: "STOP", ref: "REFUSED", sum: "REPORT", deleg: "SUB-AGENT", dec: "DECISION" },
      f_all: "All", f_dec: "Decisions", next: "next",
      findings: "Findings", f_ai: "AI conclusion", f_scan: "scanner", f_hint: "Click for details", f_none: "No findings.",
      f_open: "Open findings",
      crew: (n, w) => `${n} agent${n > 1 ? "s" : ""} · ${w} working`, lead: "LEAD", ag_st: { working: "working", thinking: "thinking", done: "done", error: "error" },
      now: "Now", last: "Last", report_w: "Report", ag_tools: "calls", ag_finds: "findings", ag_goals: "goals open / closed", hosts_n: "hosts",
      dd_ok: "done", dd_err: "error",
      lg_sub: "sub-agent",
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
    set("t_model", t.model); renderModels();
    set("t_privacy", t.privacy); set("t_anon", t.anon); set("t_anon_hint", t.anon_hint); set("t_authz", t.authz); set("t_dnsudp", t.dnsudp); set("t_clean", t.clean);
    set("t_go", t.go); set("t_est", t.est); set("nokey", t.nokey); set("t_runs", t.runs); set("t_foot", t.foot);
    set("to-list", t.to_list);
    document.querySelectorAll("#feedf button").forEach((b) => { b.textContent = b.dataset.f === "decision" ? t.f_dec : t.f_all; }); set("t_graph", t.graph); set("t_feed", t.feed); set("t_report", t.report); set("t_diff", t.diff); set("t_cov", t.cov);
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
      `<span class="chip">${t.chip_model} <b>${esc((status.models || []).map((m) => m.label).join(" / ") || "Opus 5.5")}</b></span>` +
      `<span class="chip">${status.tools || "—"} <b>${t.chip_tools}</b></span>` +
      `<span class="chip"><b>⛨</b> ${t.chip_scope}</span>`;
  }
  let model = null;
  function renderModels() {
    const t = T(), box = $("#model"), ms = status.models || [{ id: "claude-opus-5-5", label: "Opus 5.5", price: 1 }];
    if (!model || !ms.some((m) => m.id === model)) model = ms[0].id;
    box.innerHTML = ms.map((m) => `<button type="button" data-v="${esc(m.id)}" aria-pressed="${m.id === model}">${esc(m.label)}` +
      (m.price < 1 ? `<small>${esc(t.price_half)}</small>` : "") + `</button>`).join("");
    $("#t_model_hint").textContent = (t.model_hint || {})[model] || "";
  }
  function updateSliders() {
    $("#budget_v").textContent = usd($("#budget").value);
    const m = Number($("#minutes").value);
    $("#minutes_v").textContent = m ? `${m} ${T().min}` : T().auto;
    $("#minutes_v").title = m ? "" : T().auto_t;
    canGo();
  }
  function canGo() {
    const ok = status.available && !status.running.length && $("#authorized").checked && $("#seeds").value.trim().length > 0;
    $("#go").disabled = !ok;
  }
  let showHidden = false;
  function wireRuns() {
    $("#runs_hidden").addEventListener("click", () => { showHidden = !showHidden; showList(); });
    $("#runs").addEventListener("click", async (ev) => {
      const b = ev.target.closest("[data-act]");
      if (!b) return;
      ev.preventDefault(); ev.stopPropagation();
      const id = b.dataset.id, act = b.dataset.act;
      if (act === "del" && !window.confirm(T().r_del_confirm(b.dataset.seeds || "", id))) return;
      b.disabled = true;
      try {
        if (act === "del") await api("/api/ai/run/" + encodeURIComponent(id), { method: "DELETE" });
        else await api(`/api/ai/run/${encodeURIComponent(id)}/hide?hidden=${act === "hide"}`, { method: "POST" });
      } catch (e) { window.alert(e.message); }
      showList();
    });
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
    $("#model").addEventListener("click", (ev) => {
      const b = ev.target.closest("button");
      if (!b) return;
      model = b.dataset.v;
      renderModels();
    });
    $("#go").addEventListener("click", async () => {
      const err = $("#err");
      err.classList.add("hide");
      const depth = Number(($("#depth button[aria-pressed=true]") || {}).dataset?.v || 3);
      $("#go").disabled = true;
      try {
        const r = await api("/api/ai/run", { method: "POST", body: JSON.stringify({
          seeds: $("#seeds").value, budget: Number($("#budget").value), minutes: Number($("#minutes").value) || "auto",
          max_depth: depth, anon: $("#anon").checked, model, authorized: $("#authorized").checked,
          dns_udp_probes: $("#authorized").checked && $("#dnsudp").checked, clean: $("#cleanrun").checked }) });
        location.hash = r.id;
      } catch (e) {
        err.textContent = `${T().err}: ${e.message}`;
        err.classList.remove("hide");
        canGo();
      }
    });
  }

  // ---- terjedési térkép: a legutóbbi / éppen futó vizsgálat hostjai mélység szerint ----
  let spreadRun = null, spreadSeen = new Set(), spreadTimer = null;
  const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  function hostState(h) {
    let worst = -1, sev = null;
    ["vuln", "cve", "svc"].forEach((k) => (h[k] || []).forEach((f) => {
      const r = SEV_RANK[f.severity] ?? -1;
      if (r > worst) { worst = r; sev = f.severity; }
    }));
    if (worst >= 2) return sev;
    const cdn = (h.ips_info || []).length && (h.ips_info || []).every((i) => /cloudflare|akamai|fastly|amazon|google|microsoft|azure|incapsula|imperva/i.test(i.org || ""));
    if (cdn) return "cdn";
    if (h.scanned) return "scanned";
    return h.alive ? "alive" : "found";
  }
  function hash(s) { let x = 2166136261; for (let i = 0; i < s.length; i++) { x ^= s.charCodeAt(i); x = Math.imul(x, 16777619); } return (x >>> 0) / 4294967296; }
  function drawSpread(run, scan) {
    const t = T(), s = $("#spread-svg");
    s.innerHTML = "";
    const defs = svg("defs", {}, s), rg = svg("radialGradient", { id: "sp-halo" }, defs);
    svg("stop", { offset: "0", "stop-color": "var(--ai-accent)", "stop-opacity": ".22" }, rg);
    svg("stop", { offset: "1", "stop-color": "var(--ai-accent)", "stop-opacity": "0" }, rg);
    svg("circle", { cx: 100, cy: 100, r: 98, class: "sp-halo" }, s);
    const R = [0, 34, 58, 80, 96];
    const hosts = (scan && scan.hosts) || [];
    const byDepth = [[], [], [], [], []];
    hosts.forEach((h) => byDepth[Math.min(4, Math.max(0, Number(h.ai_depth) || 0) + 1)].push(h));
    const maxD = byDepth.reduce((m, a, i) => (a.length ? i : m), 0);
    for (let d = 1; d <= 4; d++) {
      svg("circle", { cx: 100, cy: 100, r: R[d], class: "sp-ring" + (run && run.live && d === maxD ? " active" : "") }, s);
      if (byDepth[d].length) { const tl = svg("text", { x: 100 + R[d] + 1.5, y: 98, class: "sp-dl" }, s); tl.textContent = String(d - 1); }
    }
    if (!run) {
      const e = svg("text", { x: 100, y: 140, class: "sp-empty" }, s); e.textContent = t.sp_none;
    }
    const linkG = svg("g", {}, s), dotG = svg("g", {}, s);
    byDepth.forEach((arr, d) => {
      if (!d) return;
      arr.sort((a, b) => hash(a.host) - hash(b.host)).forEach((h, i) => {
        const a = (i / arr.length) * Math.PI * 2 + hash(run.id + d) * Math.PI * 2;
        const x = 100 + R[d] * Math.cos(a), y = 100 + R[d] * Math.sin(a);
        if (d > 1) svg("line", { x1: 100 + R[d - 1] * Math.cos(a), y1: 100 + R[d - 1] * Math.sin(a), x2: x, y2: y, class: "sp-link" }, linkG);
        const st = hostState(h);
        const fresh = spreadSeen.size && !spreadSeen.has(h.host);
        const c = svg("circle", { cx: x.toFixed(2), cy: y.toFixed(2), r: st === "critical" || st === "high" ? 3.4 : 2.4,
          class: `sp-h ${st}${fresh ? " fresh" : ""}` }, dotG);
        const tt = document.createElementNS(SVGNS, "title"); tt.textContent = `${h.host} · ${st}`; c.appendChild(tt);
        spreadSeen.add(h.host);
      });
    });
    svg("circle", { cx: 100, cy: 100, r: 14, class: "sp-core" }, s);
    const ct = svg("text", { x: 100, y: 100, class: "sp-core-t" }, s); ct.textContent = "AI";
    // felirat + számok + jelmagyarázat
    $("#spread").setAttribute("href", run ? "#" + run.id : "#");
    $("#sc-title").textContent = run ? `${run.live ? "● " + t.sp_live : t.sp_last} · ${(run.seeds || []).join(", ")}` : "";
    const alive = hosts.filter((h) => h.alive).length, scanned = hosts.filter((h) => h.scanned).length;
    const finds = hosts.reduce((n, h) => n + ["vuln", "cve", "svc"].reduce((m, k) => m + (h[k] || []).length, 0), 0);
    $("#sc-nums").textContent = run ? t.sp_nums(hosts.length, alive, scanned, finds) + ` · ${t.sp_depth} 0–${Math.max(0, maxD - 1)}` : "";
    const cols = ["var(--ai-muted)", "var(--ai-accent)", "var(--ai-accent-2)", "var(--ai-high)"];
    $("#sc-leg").innerHTML = t.sp_leg.map((l, i) => i < 4 ? `<span><i style="background:${cols[i]}"></i>${esc(l)}</span>`
      : `<span><i style="border:1px solid var(--ai-accent)"></i>${esc(l)}</span>`).join("");
  }
  async function refreshSpread(runs) {
    clearTimeout(spreadTimer);
    const run = runs.find((r) => r.live) || runs[0] || null;
    if (!run) { spreadRun = null; drawSpread(null, null); return; }
    if (!spreadRun || spreadRun.id !== run.id) spreadSeen = new Set();
    spreadRun = run;
    let scan = null;
    try { scan = await api("/api/scan/" + run.id); } catch (e) { /* még nincs */ }
    if (currentRun) return;                        // közben átváltott a futás-nézetre
    drawSpread(run, scan);
    if (run.live) spreadTimer = setTimeout(async () => {
      if (currentRun) return;
      let rs = [];
      try { rs = await api("/api/ai/runs"); } catch (e) { /* no-op */ }
      refreshSpread(rs);
    }, 4000);
  }

  async function showList() {
    $("#v-list").classList.remove("hide");
    $("#v-run").classList.add("hide");
    try { status = await api("/api/ai/status"); } catch (e) { status = { available: false, running: [] }; }
    $("#nokey").classList.toggle("hide", !!status.available);
    renderModels();
    renderHeroChips();
    canGo();
    let all = [];
    try { all = await api("/api/ai/runs"); } catch (e) { /* üres */ }
    const nHidden = all.filter((r) => r.hidden && !r.live).length;
    const runs = all.filter((r) => showHidden || !r.hidden || r.live);
    $("#runs_count").textContent = T().runs_count(runs.length);
    const hb = $("#runs_hidden");
    hb.classList.toggle("hide", !nHidden);
    hb.setAttribute("aria-pressed", String(showHidden));
    hb.textContent = showHidden ? T().r_hide_hidden : T().r_show_hidden(nHidden);
    refreshSpread(all.filter((r) => !r.hidden || r.live));
    const box = $("#runs");
    if (!runs.length) { box.innerHTML = `<div class="empty">${esc(T().no_runs)}</div>`; return; }
    const t = T();
    box.innerHTML = runs.map((r) => {
      const frac = Math.min(1, (r.spent_usd || 0) / (r.budget_usd || 1));
      const crit = r.critical ? `<span class="crit-badge">${r.critical} ${esc(t.crit).toUpperCase()}</span>` : "";
      const act = r.live ? "" : `<span class="r-act">
          <button type="button" data-act="${r.hidden ? "unhide" : "hide"}" data-id="${esc(r.id)}" title="${esc(r.hidden ? t.r_unhide : t.r_hide)}" aria-label="${esc(r.hidden ? t.r_unhide : t.r_hide)}">${r.hidden ? "◉" : "◌"}</button>
          <button type="button" class="del" data-act="del" data-id="${esc(r.id)}" data-seeds="${esc((r.seeds || []).join(", "))}" title="${esc(t.r_del)}" aria-label="${esc(t.r_del)}">✕</button></span>`;
      return `<a class="run${r.critical ? " has-crit" : ""}${r.hidden ? " is-hidden" : ""}" href="#${esc(r.id)}">
        <div class="r1"><span class="seeds">${esc((r.seeds || []).join(", "))}</span>${state(r.status)}${act}</div>
        <div class="bar"><i style="width:${(frac * 100).toFixed(1)}%"></i></div>
        <div class="meta"><span>${esc(when(r.started))}</span><span>${usd(r.spent_usd)} / ${usd(r.budget_usd)}</span></div>
        ${r.hosts ? `<div class="meta"><span>${r.hosts} ${esc(t.hosts_n)}</span><span>${r.alive} ${esc(t.alive)} · ${r.scanned} ${esc(t.scanned)}</span></div>` : ""}
        ${r.started_by ? `<div class="meta"><span>${esc(t.started_by)}: ${esc(r.started_by)}</span></div>` : ""}
        ${crit ? `<div>${crit}</div>` : ""}</a>`;
    }).join("");
    if (status.running.length) setTimeout(() => { if (!currentRun) showList(); }, 6000);
  }

  // ------------------------------------------------------------------ futás-nézet
  let currentRun = null, lastEv = 0, timer = null, run = null, scan = null, tick = 0, graphData = null;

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
      $("#find-panel").classList.add("hide");
      lastEv = 0; tick = 0; graphData = null; scan = null; openStep = null;
      $("#feed").innerHTML = "";
      $("#summary").innerHTML = "";
      $("#flow").innerHTML = "";
      const t = T();
      $("#gauges").innerHTML = gaugeHtml("budget", t.g_budget) + gaugeHtml("time", t.g_time) + gaugeHtml("hosts", t.g_hosts) + gaugeHtml("find", t.g_find);
      $("#legend").innerHTML = `<span><i style="background:var(--ai-accent)"></i>${esc(t.lg_goal)}</span>` +
        `<span><i style="background:var(--ai-accent-2)"></i>${esc(t.lg_tool)}</span>` +
        `<span><i style="background:var(--ai-ok)"></i>${esc(t.lg_sub)}</span>` +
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
        renderFlow(graphData, run.live);
      }
      if (graphData) renderCrew(graphData.agents, run.live);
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
      (o.clean ? `<span class="chip"><b>${esc(t.clean_chip)}</b></span>` : "") +
      (run.started_by ? `<span class="chip">${esc(t.started_by)} <b>${esc(run.started_by)}</b></span>` : "") +
      (run.critical ? `<span class="crit-badge">${run.critical} ${esc(t.crit).toUpperCase()}</span>` : "");
    $("#rh-state").outerHTML = `<span class="state ${esc(run.status)}" id="rh-state">${esc(t.st[run.status] || run.status)}</span>`;
    const stop = $("#stop");
    stop.classList.toggle("hide", !run.live);
    if (run.live && !stop.dataset.mode) stop.textContent = t.stop;
    $("#live").classList.toggle("hide", !run.live);
    const links = `<a class="ai-btn ghost" href="/#${esc(run.id)}">${esc(t.links_inv)}</a>` +
      `<a class="ai-btn ghost" href="/graph#${esc(run.id)}">${esc(t.links_graph)}</a>` +
      `<a class="ai-btn ghost" href="/report?id=${esc(run.id)}&lang=${lang}">${esc(t.links_rep)}</a>` +
      (run.summary ? `<a class="ai-btn" href="/report?id=${esc(run.id)}&lang=${lang}&focus=ai">${esc(t.links_ai)}</a>` +
        `<a class="ai-btn ghost" href="/api/export/${esc(run.id)}.pdf?lang=${lang}&focus=ai">${esc(t.links_ai_pdf)}</a>` : "");
    $("#links").innerHTML = links;
  }

  function renderGauges() {
    const t = T(), o = run.opts || {};
    const bf = (run.spent_usd || 0) / (run.budget_usd || 1);
    setGauge("budget", bf, usd(run.spent_usd), `${t.of} ${usd(run.budget_usd)}`, bf > .9 ? "bad" : bf > .75 ? "warn" : "");
    const end = run.finished || Date.now() / 1000, el = end - run.started, lim = (o.minutes || 1) * 60;
    setGauge("time", el / lim, mmss(el), `${t.of} ${o.minutes} ${t.min}${o.auto_minutes ? " (" + t.auto + ")" : ""}`, el / lim > .85 ? "warn" : "");
    const hosts = (scan && scan.hosts) || [];
    const alive = hosts.filter((h) => h.alive).length, scanned = hosts.filter((h) => h.scanned).length;
    setGauge("hosts", hosts.length ? scanned / hosts.length : 0, String(hosts.length), `${alive} ${t.alive} · ${scanned} ${t.scanned}`);
    const sev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    if (run.sev_counts) Object.keys(sev).forEach((k) => { sev[k] = run.sev_counts[k] || 0; });   // szerver: IP-szinten összevonva
    else {
      hosts.forEach((h) => ["vuln", "cve", "svc"].forEach((k) => (h[k] || []).forEach((f) => { if (sev[f.severity] != null) sev[f.severity]++; })));
      (graphData ? graphData.nodes : []).filter((n) => n.kind === "finding").forEach((n) => { if (sev[n.severity] != null) sev[n.severity]++; });
    }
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
    const gf = $("#g-find");
    if (gf && !gf.dataset.wired) {
      gf.dataset.wired = "1";
      gf.classList.add("clickable");
      gf.setAttribute("role", "button");
      gf.tabIndex = 0;
      gf.setAttribute("aria-label", t.f_open);
      const open = () => { const p = $("#find-panel"); p.classList.toggle("hide"); renderFindings(); if (!p.classList.contains("hide")) p.scrollIntoView({ behavior: "smooth", block: "start" }); };
      gf.addEventListener("click", open);
      gf.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
    }
    if (!$("#find-panel").classList.contains("hide")) renderFindings();
  }

  // ---- leletek listája: az ügynök következtetései + a szkenner leletei, súlyosság szerint ----
  function renderFindings() {
    const t = T(), order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    $("#t_findings").textContent = t.findings;
    const items = [];
    (graphData ? graphData.nodes : []).filter((n) => n.kind === "finding").forEach((n) => {
      const host = String(n.label).split(": ")[0], title = String(n.label).split(": ").slice(1).join(": ");
      items.push({ sev: n.severity || "info", src: "ai", host, title, detail: n.detail || "" });
    });
    ((scan && scan.hosts) || []).forEach((h) => ["vuln", "cve", "svc"].forEach((k) => (h[k] || []).forEach((f) => {
      const bits = [f.cve, f.kev ? "KEV" : "", f.epss != null ? `EPSS ${(Number(f.epss) * 100).toFixed(0)}%` : "", f.id].filter(Boolean);
      items.push({ sev: f.severity || "info", src: "scan", host: h.host, title: f.title_en && lang === "en" ? f.title_en : (f.title || f.id), detail: bits.join(" · ") + (f.detail ? " — " + f.detail : "") });
    })));
    items.sort((a, b) => (order[a.sev] ?? 5) - (order[b.sev] ?? 5) || (a.src === "ai" ? -1 : 1));
    $("#flist").innerHTML = items.length ? items.map((f) => `<details class="fi s-${esc(f.sev)}"><summary><span class="sev">${esc(f.sev)}</span><span class="fi-t">${esc(f.title)}</span><span class="fi-h">${esc(f.host)}</span><span class="fi-s">${esc(f.src === "ai" ? t.f_ai : t.f_scan)}</span></summary>${f.detail ? `<p>${esc(f.detail)}</p>` : ""}<a href="/#${esc(currentRun)}">${esc(t.links_inv)}</a></details>`).join("")
      : `<div class="empty">${esc(t.f_none)}</div>`;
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
      case "decision": k = t.k.dec; cls = "k-dec"; x = `<span class="dec">${esc(p.text)}</span>${(p.next || []).length ? `<small>→ ${esc(t.next)}: ${esc(p.next.join(", "))}</small>` : ""}`; break;
      case "finding": k = t.k.find; cls = "k-find k-" + esc(p.severity); x = `[${esc(p.severity)}] <b>${esc(p.host)}</b> — ${esc(p.title)}${(p.evidence_ids || []).length ? ` <small>(${esc(p.evidence_ids.join(", "))})</small>` : ""}`; break;
      case "finding_rejected": k = t.k.ref; cls = "k-ref"; x = `<b>${esc(p.host || "")}</b> — ${esc(p.title || "")} <small>✗ ${esc(p.reason || "")}</small>`; break;
      case "refusal": k = t.k.ref; cls = "k-ref"; x = esc(p.category || "refusal"); break;
      case "stop": k = t.k.stop; cls = "k-stop"; x = esc(p.reason); break;
      case "summary": k = t.k.sum; cls = "k-done"; x = "✓"; break;
      case "delegate_done": k = t.k.deleg; cls = "k-deleg"; x = `<b>${esc(p.to)}</b> — ${esc(p.status === "error" ? t.dd_err : t.dd_ok)} · ${usd(p.spent_usd)}`; break;
      case "delegate": k = t.k.deleg; cls = "k-deleg"; x = `<b>${esc(p.to)}</b> — ${esc(p.task)}<small>${esc(p.model)} · ${esc(p.hosts)} hosts · ${usd(p.budget_usd)}</small>`; break;
      default: return;   // cost: a mérő mutatja
    }
    const feed = $("#feed");
    setCursor(false);
    if (p.agent && p.agent !== "main" && e.kind !== "delegate") x = `<span class="agw">${esc(p.agent)}</span>` + x;
    feed.insertAdjacentHTML("beforeend", `<div class="fl${e.kind === "decision" ? " is-dec" : ""}"><span class="ts">${ts}</span><span class="k ${cls}">${esc(k)}</span><span class="x">${x}</span></div>`);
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
  // ---- lefedettségi mátrix: összesítő sáv ellenőrzésenként + a hiányzó cellák hostonként ----
  function renderCoverage() {
    const t = T(), m = run.coverage, p = $("#cov-panel");
    p.classList.toggle("hide", !m || !m.rows || !m.rows.length);
    if (!m || !m.rows || !m.rows.length) return;
    $("#cov_meta").textContent = `${m.n_hosts} host${m.final ? "" : " · live"}`;
    const order = ["done", "error", "skipped_rule", "skipped_budget", "pending", "not_run", "n_a"];
    const bars = m.checks.map((c) => {
      const tot = m.totals[c], n = Object.values(tot).reduce((a, b) => a + b, 0) || 1;
      const seg = order.filter((s) => tot[s]).map((s) => `<i class="cv-${s}" style="width:${(tot[s] / n * 100).toFixed(1)}%" title="${esc(t.cov_s[s])}: ${tot[s]}"></i>`).join("");
      return `<div class="cv-row"><span class="cv-l">${esc(t.cov_c[c] || c)}</span><span class="cv-bar">${seg}</span><span class="cv-n mono">${tot.done}/${n - tot.n_a}</span></div>`;
    }).join("");
    const legend = order.map((s) => `<span class="cv-key"><i class="cv-${s}"></i>${esc(t.cov_s[s])}</span>`).join("");
    const gaps = m.rows.map((r) => ({ r, g: m.checks.filter((c) => ["error", "skipped_rule", "skipped_budget", "pending", "not_run"].includes(r.cells[c])) })).filter((x) => x.g.length);
    const list = gaps.slice(0, 80).map(({ r, g }) => `<li><span class="mono">${esc(r.host)}</span> ${g.map((c) => `<span class="cv-chip cv-${r.cells[c]}" title="${esc((r.why || {})[c] || "")}">${esc(t.cov_c[c] || c)}: ${esc(t.cov_s[r.cells[c]])}</span>`).join(" ")}</li>`).join("");
    $("#cov").innerHTML = `<div class="cv-bars">${bars}</div><div class="cv-legend">${legend}</div>` +
      (gaps.length ? `<div class="dbox"><h3>${esc(t.cov_gaps)} · ${gaps.length}</h3><ul class="cv-gaps">${list}</ul></div>` : `<div class="empty">${esc(t.cov_none)}</div>`);
  }
  function renderReport() {
    const t = T(), box = $("#summary");
    if (run.summary) {
      if (box.dataset.for !== run.id + run.status) { box.innerHTML = md(run.summary); box.dataset.for = run.id + run.status; }
      $("#report_meta").textContent = (run.finished ? when(run.finished) : "") + " · EN";
    } else {
      box.dataset.for = "";
      const late = !run.live && ["canceled", "error"].includes(run.status);
      box.innerHTML = run.live ? `<div class="wait"><span class="spin"></span>${esc(t.report_wait)}</div>` : `<div class="empty">${esc(late ? t.late_note : t.report_none)}</div>`;
      const lb = $("#late-report");
      lb.classList.toggle("hide", !late);
      lb.textContent = t.late_report;
    }
    if (run.summary) $("#late-report").classList.add("hide");
    renderCoverage();
    const d = run.diff, dp = $("#diff-panel");
    dp.classList.toggle("hide", !d);
    if (!d) return;
    $("#diff_meta").textContent = run.prev_run || "";
    const nr = (d.not_rescanned || []).length ? `<div class="dbox"><h3>${esc(t.not_rescanned)} · ${d.not_rescanned.length}</h3><ul class="muted">${d.not_rescanned.map((x) => `<li>· ${esc(x)}</li>`).join("")}</ul></div>` : "";
    if (d.empty) { $("#diff").innerHTML = `<div class="empty">${esc(t.diff_none)}</div>${nr}`; return; }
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
    $("#diff").innerHTML = html + nr;
  }

  // ---- felderítési folyamat: célok kártyán, alattuk a lépések és leletek időrendben, alagensek behúzva ----
  let openStep = null;
  // eszköz → (kategória, ikon): felderítés / szkennelés / ellenőrzés / intel / leltár
  const TOOLS = {
    discover_subdomains: ["disc", "⌖"], dns_probe: ["disc", "⌁"], add_targets: ["disc", "+"], org_ip_lookup: ["disc", "⌗"],
    related_domains: ["intel", "⇄"], code_search: ["intel", "‹›"], cloud_buckets: ["intel", "☁"], lookalike_domains: ["intel", "≈"],
    port_scan: ["scan", "◎"], cve_check: ["check", "⚠"], exposed_tools: ["check", "◈"], content_discovery: ["check", "⌕"], supply_chain_map: ["check", "⛓"], dns_posture: ["check", "✉"],
    coverage_matrix: ["info", "▦"], scope_decision: ["info", "⚖"], tls_posture: ["info", "🔒"],
    inventory: ["info", "☰"], host_details: ["info", "ⓘ"],
  };

  // ---- ügynökök: ki dolgozik, min, mennyiért ----
  function renderCrew(list, live) {
    const t = T(), box = $("#crew");
    if (!list || !list.length || (list.length === 1 && !live && !list[0].tools)) { box.innerHTML = ""; return; }
    const now = Date.now() / 1000;
    const model = (m) => String(m || "").replace("claude-", "").replace(/-(\d)-(\d)$/, " $1.$2");
    const state = (a) => (a.state === "working" && !a.running.length ? "thinking" : a.state);
    const working = list.filter((a) => a.state === "working").length;
    const tg = (r) => r.targets.length ? `<span class="tg">${r.targets.slice(0, 4).map((x) => `<code>${esc(x)}</code>`).join("")}${r.n_targets > 4 ? `<em>+${r.n_targets - 4}</em>` : ""}</span>` : "";
    const run1 = (r) => { const [cat, ic] = TOOLS[r.tool] || ["info", "•"];
      return `<li class="c-${cat}"><i>${esc(ic)}</i><b>${esc(r.tool)}</b><span class="el mono">${mmss(now - r.since)}</span><p>${esc(r.intent || "")}</p>${tg(r)}</li>`; };
    const card = (a) => {
      const st = state(a), budget = Number(a.budget_usd) || 0, pct = budget ? Math.min(100, (a.spent_usd / budget) * 100) : 0;
      let body = "";
      if (st === "working") body = `<div class="cw-k">${esc(t.now)}</div><ul class="cw-run">${a.running.map(run1).join("")}</ul>`;
      else if (st === "thinking") body = `<div class="cw-k">${esc(t.ag_st.thinking)}…</div>${a.last_decision ? `<p class="cw-dec">${esc(a.last_decision.text)}</p>` : ""}`;
      else if (a.report) body = `<div class="cw-k">${esc(t.report_w)}</div><p class="cw-rep">${esc(a.report)}</p>`;
      else if (a.last_tool) body = `<div class="cw-k">${esc(t.last)}</div><p class="cw-rep"><b>${esc(a.last_tool.tool)}</b> — ${esc(a.last_tool.intent || "")}</p>`;
      const hosts = a.host_count ? `<div class="cw-hosts"><span>${a.host_count} ${esc(t.hosts_n)}</span>${a.hosts.slice(0, 6).map((h) => `<code>${esc(h)}</code>`).join("")}${a.host_count > 6 ? `<em>+${a.host_count - 6}</em>` : ""}</div>` : "";
      return `<article class="cw s-${st}${a.role === "lead" ? " is-lead" : ""}">
        <header><span class="cw-n">${esc(a.role === "lead" ? t.lead : a.name)}</span><span class="cw-m">${esc(model(a.model))}</span><span class="cw-s"><i></i>${esc(t.ag_st[st] || st)}</span></header>
        ${a.task ? `<p class="cw-task">${esc(a.task)}</p>` : ""}
        ${hosts}${body}
        <footer><span><b>${a.tools}</b> ${esc(t.ag_tools)}</span><span><b>${a.findings}</b> ${esc(t.ag_finds)}</span><span title="${esc(t.ag_goals)}"><b>${a.goals_open}/${a.goals_closed}</b> ${esc(t.lg_goal)}</span>
          <span class="cw-usd mono">${usd(a.spent_usd)}${budget && a.role !== "lead" ? ` / ${usd(budget)}` : ""}</span></footer>
        ${budget && a.role !== "lead" ? `<div class="cw-bar"><i style="width:${pct.toFixed(1)}%"></i></div>` : ""}
      </article>`;
    };
    box.innerHTML = `<div class="crew-h mono">${esc(t.crew(list.length, working))}</div><div class="crew-g">${list.map(card).join("")}</div>`;
  }

  function renderFlow(g, live) {
    const t = T(), box = $("#flow");
    const byId = new Map(g.nodes.map((n) => [n.id, n]));
    const kids = new Map(), hasParent = new Set();
    g.edges.forEach((e) => { if (!kids.has(e.from)) kids.set(e.from, []); kids.get(e.from).push(e.to); hasParent.add(e.to); });
    const latest = live ? Math.max(-1, ...g.nodes.filter((n) => n.kind === "tool_call").map((n) => n.id)) : -1;
    const brief = (n) => {
      const kv = {};
      String(n.detail || "").split(",").forEach((x) => { const m = x.match(/^\s*(\w+): (.*)$/); if (m) kv[m[1]] = m[2].trim(); });
      if (kv.error) return "";
      if (kv.added) return `+${kv.added} host`;
      if (kv.hosts) return `${kv.hosts} host`;
      if (kv.prefix_total) return `${kv.prefix_total} prefix`;
      if (kv.total) return `${kv.total} host`;
      return "";
    };
    const chip = (n) => {
      const tool = String(n.label).split(":")[0], b = brief(n), [cat, ic] = TOOLS[tool] || ["info", "•"];
      return `<button type="button" class="st c-${cat}${n.error ? " err" : ""}${n.id === latest ? " latest" : ""}" data-n="${n.id}" aria-expanded="${openStep === n.id}"><i>${esc(ic)}</i><b>${esc(tool)}</b>${b ? `<span>${esc(b)}</span>` : ""}</button>`;
    };
    const fline = (n) => {
      const title = String(n.label).split(": ").slice(1).join(": ") || n.label, host = String(n.label).split(": ")[0];
      return `<button type="button" class="fdr ${esc(n.severity || "info")}" data-n="${n.id}" aria-expanded="${openStep === n.id}"><span class="sev">${esc(n.severity || "info")}</span><span class="ft">${esc(title)}</span><span class="fh">${esc(host)}</span></button>`;
    };
    const detail = (n) => {
      if (openStep !== n.id) return "";
      const head = n.kind === "finding" ? `${t.lg_find} · ${n.severity}` : t.lg_tool;
      return `<div class="sd"><b>${esc(head)}</b>${esc(n.label)}${n.detail ? `<br>${esc(n.detail)}` : ""}</div>`;
    };
    const goal = (n) => {
      const ch = (kids.get(n.id) || []).map((id) => byId.get(id)).filter(Boolean).sort((a, b) => a.id - b.id);
      const steps = ch.filter((c) => c.kind === "tool_call");
      const finds = ch.filter((c) => c.kind === "finding");
      const subs = ch.filter((c) => c.kind === "goal" || c.kind === "delegate");
      const open = steps.concat(finds).find((c) => c.id === openStep);
      const isLive = live && n.status !== "closed";
      const worst = ["critical", "high", "medium", "low", "info"].find((sv) => finds.some((f) => f.severity === sv));
      return `<div class="fg${n.status === "closed" ? " closed" : ""}${isLive ? " is-live" : ""}${n.agent && n.agent !== "main" ? " sub" : ""}${worst ? " w-" + worst : ""}">
        <div class="fg-h"><span class="fg-t">${esc(n.label)}</span><span class="fg-m">${steps.length ? `<em>${steps.length} ${esc(t.lg_tool)}</em>` : ""}${finds.length ? `<em class="fm">${finds.length} ${esc(t.lg_find)}</em>` : ""}</span></div>
        ${n.result ? `<p class="fg-r">${esc(n.result)}</p>` : ""}
        ${steps.length ? `<div class="steps">${steps.map(chip).join("")}</div>` : ""}
        ${finds.length ? `<div class="fdl">${finds.map(fline).join("")}</div>` : ""}
        ${open ? detail(open) : ""}
        ${subs.map((s2) => s2.kind === "goal" ? goal(s2) : deleg(s2)).join("")}
      </div>`;
    };
    const deleg = (n) => {
      const ch = (kids.get(n.id) || []).map((id) => byId.get(id)).filter(Boolean).sort((a, b) => a.id - b.id);
      const model = String(n.detail || "").split(" · ")[0].replace("claude-", "").replace(/-(\d)-(\d)$/, " $1.$2");
      return `<div class="sub-g"><div class="sub-h"><span class="ag">${esc(n.agent || "")}</span><span class="am">${esc(model)}</span><span class="at">${esc(String(n.label).split(": ").slice(1).join(": "))}</span><small>${esc(String(n.detail || "").split(" · ").slice(1).join(" · "))}</small></div>${ch.filter((c) => c.kind === "goal").map(goal).join("")}</div>`;
    };
    const roots = g.nodes.filter((n) => !hasParent.has(n.id) && n.kind === "goal").sort((a, b) => a.id - b.id);
    box.innerHTML = roots.map(goal).join("") || `<div class="empty">—</div>`;
    const c = (k) => g.nodes.filter((n) => n.kind === k).length;
    $("#graph_meta").textContent = t.graph_meta(c("goal"), c("tool_call"), c("finding"));
  }

  function wireFeedFilter() {
    $("#feedf").addEventListener("click", (ev) => {
      const b = ev.target.closest("button");
      if (!b) return;
      document.querySelectorAll("#feedf button").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
      $("#feed").classList.toggle("only-dec", b.dataset.f === "decision");
    });
  }

  function wireRun() {
    wireFeedFilter();
    $("#find-close").addEventListener("click", () => $("#find-panel").classList.add("hide"));
    $("#to-list").addEventListener("click", () => { location.hash = ""; });
    $("#flow").addEventListener("click", (ev) => {
      const b = ev.target.closest("[data-n]");
      if (!b) return;
      const id = Number(b.dataset.n);
      openStep = openStep === id ? null : id;
      if (graphData) renderFlow(graphData, run && run.live);
    });
    $("#late-report").addEventListener("click", async () => {
      const b = $("#late-report");
      b.disabled = true;
      try { await api(`/api/ai/run/${currentRun}/report`, { method: "POST" }); b.classList.add("hide"); }
      catch (e) { b.textContent = e.message; }
      b.disabled = false;
      poll();
    });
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
  wireRuns();
  wireRun();
  applyLang();
  window.addEventListener("hashchange", () => route(false));
  route(false);
})();
