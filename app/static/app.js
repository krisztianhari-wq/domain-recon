// domain-recon – kliens: passzív + aktív fázis, posture, gazdagítás, hover-infók. Szövegek: i18n.js
"use strict";
const $ = s => document.querySelector(s);
const $$ = s => [...document.querySelectorAll(s)];
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const L = () => t("locale");
// Régi (egynyelvű, HU) findingök render-idejű EN-fordítása – ne kelljen újraszkennelni.
const _HU2EN = [
  ["PHP-CGI argumentuminjekció (RCE)", "PHP-CGI argument injection (RCE)"],
  ["Confluence OGNL-injekció (RCE)", "Confluence OGNL injection (RCE)"],
  ["Confluence jogosultság-megkerülés", "Confluence broken access control"],
  ["Atlassian Confluence észlelve", "Atlassian Confluence detected"],
  ["Kitett phpinfo (információszivárgás)", "Exposed phpinfo (information disclosure)"],
  ["Nyílt Elasticsearch (auth nélkül)", "Open Elasticsearch (no auth)"],
  ["Elérhető Grafana bejelentkezés", "Reachable Grafana login"],
  ["Kitett Apache server-status", "Exposed Apache server-status"],
  ["Nyitott könyvtárlistázás", "Open directory listing"],
  ["Kitett Spring actuator", "Exposed Spring actuator"],
  ["Kitett .git könyvtár", "Exposed .git directory"],
  ["Kitett .env fájl", "Exposed .env file"],
  ["Kitett Prometheus", "Exposed Prometheus"],
  ["Elérhető Kibana", "Reachable Kibana"],
  ["verzió nem olvasható ki – ellenőrizd a", "version not readable – check against"],
  ["verzió alapján, alap konfig érintett", "by version, default config affected"],
  ["alap konfig érintett", "default config affected"],
  ["csak Windows+CGI érintett – ellenőrzendő", "Windows+CGI only – verify"],
  ["csak Windows+CGI – ellenőrzendő", "Windows+CGI only – verify"],
  ["Windows+CGI megerősítve", "Windows+CGI confirmed"],
  ["mod_proxy esetén", "mod_proxy only"],
  ["cluster_name jelen van", "cluster_name present"],
  ["javítva:", "fixed:"],
  ["tartalmaz:", "contains:"],
  [" ellen", ""],
];
const toEn = s => { s = s || ""; for (const [hu, en] of _HU2EN) if (s.includes(hu)) s = s.split(hu).join(en); return s; };
// Találat nyelvfüggő mezője (title/evidence): EN-nél a *_en, ha van; különben a HU render-időben EN-re fordítva.
const fl = (v, key) => LANG === "en" ? (v[key + "_en"] || toEn(v[key])) : (v[key] || "");

let current = null, poll = null, hosts = [], scan = {}, liveFilter = "all", bruteSuggested = false;

function segValue(id) { const b = $(`#${id} button.on`); return b ? b.dataset.v : null; }
$$("#ports button, #intensity button, #livefilter button").forEach(b => {
  b.addEventListener("click", () => {
    b.parentElement.querySelectorAll("button").forEach(x => x.classList.remove("on"));
    b.classList.add("on");
    if (b.parentElement.id === "ports") $("#customwrap").classList.toggle("hide", b.dataset.v !== "custom");
    if (b.parentElement.id === "livefilter") { liveFilter = b.dataset.v; renderHosts(); }
  });
});

// ---- passzív indítás ----
async function startScan() {
  const domain = $("#domain").value.trim();
  const useImport = hasImport();
  if (!domain && !useImport) { $("#domain").focus(); return; }
  bruteSuggested = false;
  $("#go").disabled = true;
  const body = useImport
    ? ((importedHosts && importedHosts.length)
        ? {hosts: importedHosts, ips: importedIps || [], source: importedSource}
        : {ips: importedIps, source: importedSource})
    : {domain};
  try {
    const r = await fetch("/api/scan", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
    if (!r.ok) { const e = await r.json().catch(() => ({})); alert(e.detail || t("err_start")); $("#go").disabled = false; return; }
    const s = await r.json();
    clearImport();
    current = s.id;
    try { history.replaceState(null, "", `#${s.id}`); } catch (e) { /* no-op */ }
    $("#results").classList.remove("hide");
    $("#ctxbar").classList.remove("hide");
    startPoll();
  } catch (e) { alert(t("err_start")); $("#go").disabled = false; }
}

// ---- Domainek / IP-k betöltése XLS/CSV-ből ----
let importedIps = null, importedHosts = null, importedSource = "";
function hasImport() { return (importedHosts && importedHosts.length) || (importedIps && importedIps.length); }
function clearImport() {
  importedIps = null; importedHosts = null; importedSource = "";
  const n = $("#importnote"); if (n) { n.classList.add("hide"); n.classList.remove("warn"); n.textContent = ""; }
}
async function onImportFile(ev) {
  const f = ev.target.files && ev.target.files[0];
  ev.target.value = "";                 // ugyanaz a fájl újra választható legyen
  if (!f) return;
  const note = $("#importnote");
  note.classList.remove("hide", "warn"); note.textContent = t("import_loading");
  try {
    const r = await fetch("/api/import?name=" + encodeURIComponent(f.name), {method: "POST", body: f});
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { note.classList.add("warn"); note.textContent = j.detail || t("import_err"); return; }
    const nd = j.domain_count || 0, ni = j.count || 0;
    if (!nd && !ni) { clearImport(); note.classList.add("warn"); note.textContent = t("import_none"); return; }
    importedHosts = j.domains || []; importedIps = j.ips || []; importedSource = j.source || f.name;
    $("#domain").value = "";
    // „N domain + M IP betöltve (fájl) — indítsd a leltárt." (a nulla tagot elhagyjuk)
    const parts = [];
    if (nd) parts.push(t("import_dom").replace("{n}", nd));
    if (ni) parts.push(t("import_ip").replace("{n}", ni));
    note.textContent = t("import_ready").replace("{what}", parts.join(" + ")).replace("{f}", importedSource)
      + (j.truncated ? " " + t("import_trunc") : "");
  } catch (e) { note.classList.add("warn"); note.textContent = t("import_err"); }
}

// ---- Cég → IP-tartományok (RIR/BGP) ----
async function orgSearch() {
  const q = $("#orgq").value.trim();
  if (!q) { $("#orgq").focus(); return; }
  const note = $("#orgnote"), res = $("#orgresult");
  $("#orgsearch").disabled = true;
  note.classList.remove("hide", "warn"); note.textContent = t("org_loading");
  res.classList.add("hide"); res.innerHTML = "";
  try {
    const d = await (await fetch("/api/orgip?q=" + encodeURIComponent(q))).json();
    if (d.detail) { note.classList.add("warn"); note.textContent = d.detail; return; }
    note.classList.add("hide");
    renderOrgResult(d);
  } catch (e) { note.classList.add("warn"); note.textContent = t("org_err"); }
  finally { $("#orgsearch").disabled = false; }
}

// jelleg (kind) → alapból bejelölve? (fix/kiosztott/ismeretlen igen; dinamikus/szülő nem)
const ORG_KIND_UNCHECK = {dynamic: 1, allocation: 1, aggregate: 1};
let ORG_CAP = 750;

function orgKindTag(kind) {
  if (kind === "fixed")      return `<span class="tag fix">${t("ok_fixed")}</span>`;
  if (kind === "dynamic")    return `<span class="tag dyn">${t("ok_dynamic")}</span>`;
  if (kind === "allocation") return `<span class="tag alloc">${t("ok_alloc")}</span>`;
  if (kind === "aggregate")  return `<span class="tag alloc">${t("ok_agg")}</span>`;
  if (kind === "assigned")   return `<span class="tag">${t("ok_assigned")}</span>`;
  return "";
}

// egy prefix szkennelhető hoszt-száma (IPv4 pontos; IPv6 gyakorlatilag végtelen)
function prefixHosts(cidr) {
  const parts = String(cidr).split("/");
  if (parts.length < 2) return 1;
  if (cidr.includes(":")) return Infinity;
  const bits = 32 - parseInt(parts[1], 10);
  if (!(bits > 0)) return 1;
  const n = Math.pow(2, bits);
  return bits >= 2 ? n - 2 : n;          // hálózat/broadcast levonva
}

function updateOrgRatio() {
  const el = $("#orgratio"); if (!el) return;
  let total = 0;
  $$(".orgpfx").forEach(c => { if (c.checked) total += prefixHosts(c.value); });
  const scanned = Math.min(total, ORG_CAP);
  const totTxt = total === Infinity ? t("org_many") : total.toLocaleString();
  el.textContent = t("org_ratio").replace("{sel}", totTxt).replace("{scan}", scanned.toLocaleString()).replace("{cap}", ORG_CAP.toLocaleString());
  el.classList.toggle("warn", total > ORG_CAP);
}

function renderOrgResult(d) {
  const res = $("#orgresult");
  const pfx = d.prefixes || [];
  ORG_CAP = d.scan_cap || 750;
  const orgs = (d.orgs || []).map(o => `<span class="tag">${esc(o.handle)}${o.name ? " · " + esc(o.name) : ""} (${esc(o.source)})</span>`).join(" ");
  const asns = (d.asns || []).map(a => `<span class="tag">${esc(a.asn)}${a.name ? " " + esc(a.name) : ""}</span>`).join(" ");
  res.classList.remove("hide");
  if (!pfx.length) { res.innerHTML = `${orgs || asns ? `<div class="kv">${orgs} ${asns}</div>` : ""}<p class="empty">${t("org_none")}</p>`; return; }
  const rows = pfx.map(p => {
    const kind = p.kind || "unknown";
    const checked = ORG_KIND_UNCHECK[kind] ? "" : "checked";
    return `<label class="orgrow" data-kind="${esc(kind)}"><input type="checkbox" class="orgpfx" value="${esc(p.prefix)}" ${checked}>
    <span class="m">${esc(p.prefix)}</span>${orgKindTag(kind)}<span class="hd">${esc(p.netname || p.source || "")}${p.cc ? " · " + esc(p.cc) : ""}</span></label>`;
  }).join("");
  const notes = (d.notes || []).map(n => `<p class="note">${esc(n)}</p>`).join("");
  res.innerHTML = `
    ${orgs ? `<div class="kv"><b>${t("org_orgs")}:</b> ${orgs}</div>` : ""}
    ${asns ? `<div class="kv"><b>ASN:</b> ${asns}</div>` : ""}
    <div class="kv" style="align-items:center;gap:8px;flex-wrap:wrap"><b>${t("org_prefixes")} (${pfx.length}):</b>
      <button class="btn" id="orgall" type="button">${t("org_all")}</button>
      <button class="btn primary go" id="orgscan" type="button">${t("org_scan")}</button>
      <span id="orgratio" class="hd"></span></div>
    <div class="pills orgfilter">
      <button type="button" data-k="all" class="on">${t("org_f_all")}</button>
      <button type="button" data-k="fixed">${t("org_f_fixed")}</button>
      <button type="button" data-k="dynamic">${t("org_f_dyn")}</button>
      <button type="button" data-k="parent">${t("org_f_parent")}</button>
    </div>
    <p class="note orgcaveat">${t("org_caveat")}</p>
    <div class="orglist">${rows}</div>${notes}`;
  $("#orgall").addEventListener("click", () => { const cbs = $$(".orgpfx"); const on = cbs.every(c => c.checked); cbs.forEach(c => c.checked = !on); updateOrgRatio(); });
  $("#orgscan").addEventListener("click", orgScan);
  $$(".orgpfx").forEach(c => c.addEventListener("change", updateOrgRatio));
  $$(".orgfilter button").forEach(b => b.addEventListener("click", () => {
    $$(".orgfilter button").forEach(x => x.classList.toggle("on", x === b));
    const k = b.dataset.k;
    $$(".orgrow").forEach(r => {
      const rk = r.dataset.kind;
      const show = k === "all" || rk === k || (k === "parent" && (rk === "allocation" || rk === "aggregate"));
      r.classList.toggle("hide", !show);
    });
  }));
  updateOrgRatio();
}

function orgScan() {
  const sel = $$(".orgpfx").filter(c => c.checked).map(c => c.value);
  if (!sel.length) { alert(t("org_pick")); return; }
  importedHosts = null; importedIps = sel;
  importedSource = ($("#orgq").value.trim() + " (RIR)").slice(0, 60);
  const w = $("#orgipwrap"); if (w) w.open = false;
  startScan();                       // {ips: prefixek, source} → IP-leltár (CIDR→IP)
}

// ---- aktív indítás ----
async function startActive() {
  if (!current) return;
  const body = {
    ports: segValue("ports"), custom_ports: $("#customports").value.trim(),
    intensity: segValue("intensity"), brute: $("#brute").checked, allow_private: $("#allowprivate").checked,
  };
  $("#activego").disabled = true;
  try {
    const r = await fetch(`/api/scan/${current}/active`, {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
    if (!r.ok) { const e = await r.json().catch(() => ({})); alert(e.detail || t("err_start")); $("#activego").disabled = false; return; }
    $("#activeprog").classList.remove("hide");
    startPoll();
  } catch (e) { alert(t("err_start")); $("#activego").disabled = false; }
}

async function startCve() {
  if (!current) return;
  $("#cvego").disabled = true;
  try {
    const r = await fetch(`/api/scan/${current}/cve`, {method: "POST"});
    if (!r.ok) { const e = await r.json().catch(() => ({})); alert(e.detail || t("err_start")); $("#cvego").disabled = false; return; }
    $("#cveprog").classList.remove("hide");
    startPoll();
  } catch (e) { alert(t("err_start")); $("#cvego").disabled = false; }
}

async function startSvc() {   // kitett AI/low-code/monitoring eszközök felderítése az élő hostokon
  if (!current) return;
  $("#svcgo").disabled = true;
  try {
    const r = await fetch(`/api/scan/${current}/svc`, {method: "POST"});
    if (!r.ok) { const e = await r.json().catch(() => ({})); alert(e.detail || t("err_start")); $("#svcgo").disabled = false; return; }
    $("#svcprog").classList.remove("hide");
    startPoll();
  } catch (e) { alert(t("err_start")); $("#svcgo").disabled = false; }
}

// „Mindet (SEO nélkül)” — a vizsgálatok egyszerre indíthatók, mert a fázis-végpontok csak a saját
// fázisukra adnak 409-et (nincs kereszt-zár). A SEO szándékosan kimarad: külön, szűk scope-ú audit.
async function startAll() {
  if (!current) return;
  const s = scan, busy = k => ["queued", "running"].includes(s[k]);
  $("#allgo").disabled = true;
  const jobs = [];
  if (!busy("active_status")) jobs.push(startActive());
  if (!busy("cve_status")) jobs.push(startCve());
  if (!busy("svc_status")) jobs.push(startSvc());
  if (s.opts && s.opts.target_kind === "hostlist" && !busy("sub_status")) jobs.push(startSubdomains());
  await Promise.allSettled(jobs);
}

// A vizsgálat-választó sáv: a passzív után jelenik meg; a „Mindet” gomb fut közben letiltva.
function renderScanpick(s) {
  const passiveDone = ["done", "error", "canceled"].includes(s.status);
  $("#scanpick").classList.toggle("hide", !passiveDone || s.status === "error");
  const anyRun = ["active_status", "cve_status", "svc_status", "sub_status"].some(k => ["queued", "running"].includes(s[k]));
  $("#allgo").disabled = anyRun;
  $("#allgo").textContent = anyRun ? t("all_running") : t("all_go");
}

async function startSubdomains() {   // domain-leltár: aldomén-felderítés az összes betöltött domainre
  if (!current) return;
  $("#subgo").disabled = true;
  try {
    const r = await fetch(`/api/scan/${current}/subdomains`, {method: "POST"});
    if (!r.ok) { const e = await r.json().catch(() => ({})); alert(e.detail || t("err_start")); $("#subgo").disabled = false; return; }
    $("#subprog").classList.remove("hide");
    startPoll();
  } catch (e) { alert(t("err_start")); $("#subgo").disabled = false; }
}

function startPoll() { stopPoll(); tick(); poll = setInterval(tick, 1500); }
function stopPoll() { if (poll) { clearInterval(poll); poll = null; } }

async function tick() {
  if (!current) return;
  let s;
  try { s = await (await fetch(`/api/scan/${current}`, {cache: "no-store"})).json(); }
  catch (e) { return; }
  scan = s; hosts = s.hosts || [];
  renderProgress(s); renderActive(s); renderCve(s); renderSvc(s); renderDisco(s); renderExt(s); renderLookalike(s); renderSeo(s); renderSubdomains(s); renderScanpick(s); renderStats(); renderPosture(s); renderHosts();
  $("#md").href = `/report?id=${current}&lang=${LANG}`;   // nyomtatható PDF-jelentés (a UI nyelvén)
  $("#md").target = "_blank";
  $("#xlsx").href = `/api/export/${current}.xlsx`;
  $("#csv").href = `/api/export/${current}.csv`;
  $("#json").href = `/api/export/${current}.json`;
  $("#graphlink").href = `/graph#${current}`;
  const passiveDone = ["done", "error", "canceled"].includes(s.status);
  const activeIdle = !["queued", "running"].includes(s.active_status);
  const cveIdle = !["queued", "running"].includes(s.cve_status);
  const svcIdle = !(["queued", "running"].includes(s.svc_status) || ["queued", "running"].includes(s.disco_status));
  const subIdle = !["queued", "running"].includes(s.sub_status);
  const seoIdle = !["queued", "running"].includes(s.seo_status) && !["queued", "running"].includes(s.lk_status)
    && !Object.values(s.ext || {}).some(x => x && x.status === "running");
  if (passiveDone && activeIdle && cveIdle && svcIdle && subIdle && seoIdle) { stopPoll(); $("#go").disabled = false; $("#activego").disabled = false; $("#cvego").disabled = false; $("#svcgo").disabled = false; $("#discogo").disabled = false; $("#seogo").disabled = false; $("#subgo").disabled = false; loadHistory(); }
}

function renderCve(s) {
  const passiveDone = ["done", "error", "canceled"].includes(s.status);
  $("#cvecard").classList.toggle("hide", !passiveDone || s.status === "error");
  const running = ["queued", "running"].includes(s.cve_status);
  $("#cvego").disabled = running;
  $("#cvego").textContent = running ? t("cve_running") : (s.cve_status === "done" ? t("cve_done") + " · " + t("cve_go") : t("cve_go"));
  $("#cveprog").classList.toggle("hide", !running);
  if (running) {
    const fill = $("#cprogbar").querySelector("i");
    const pct = s.cve_total ? Math.round(s.cve_done / s.cve_total * 100) : 0;
    fill.style.width = pct + "%";
    $("#cstage").textContent = t("cve_scanning");
    $("#cprogtxt").textContent = `${s.cve_done || 0} / ${s.cve_total || 0}`;
  }
}

let KT_ON = false;   // a szerveren elérhető-e a kemtrail (/api/version)
let BD_ON = false;   // a szerveren be van-e állítva a Brandefense-csatoló (/api/version)

const OPTIN_KINDS = ["dnsactive", "udp"];   // jogilag érzékeny próbák: csak a kifejezett jelölőnégyzettel indulnak

async function startExt(kind) {   // bővített felderítés: related / code / cloud
  if (!current) return;
  const kws = ["cloud", "mobile"].includes(kind) ? ($("#ext-kw").value || "").split(/[,;]+/).map(x => x.trim()).filter(Boolean) : [];
  try {
    const r = await fetch(`/api/scan/${current}/ext/${kind}`, {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({keywords: kws, ...(OPTIN_KINDS.includes(kind) ? {dns_udp_probes: $("#ext-optin").checked} : {})})});
    if (!r.ok) { const e = await r.json().catch(() => ({})); alert(e.detail || t("err_start")); return; }
    startPoll();
  } catch (e) { alert(t("err_start")); }
}

function probeLog(log) {   // az elküldött próbák bizonyítéka (összecsukva)
  if (!log || !log.length) return "";
  return `<details><summary>${esc(t("probe_log", log.length))}</summary><div class="tablewrap"><table><tr><th>UTC</th><th>${esc(t("probe_sent"))}</th><th>${esc(t("probe_result"))}</th></tr>`
    + log.map(l => `<tr><td class="m">${esc(l.t)}</td><td class="m">${esc(l.probe)} ${esc(l.target)}:${l.port} <span class="muted">${esc(l.sent)}</span></td><td class="m">${esc(l.result)}</td></tr>`).join("") + "</table></div></details>";
}

function renderExt(s) {
  const passiveDone = ["done", "error", "canceled"].includes(s.status);
  $("#extcard").classList.toggle("hide", !passiveDone || s.status === "error" || (s.opts || {}).target_kind === "ip");
  const ext = s.ext || {};
  $("#ext-brandefense").classList.toggle("hide", !BD_ON);
  $("#ext-kemtrail").classList.toggle("hide", !KT_ON);
  ["related", "code", "cloud", "edge", "api", "supply", "routing", "mobile", "kemtrail", "dnsactive", "udp", "brandefense"].forEach(k => {
    const run = (ext[k] || {}).status === "running";
    const b = $("#ext-" + k);
    b.disabled = run || (OPTIN_KINDS.includes(k) && !$("#ext-optin").checked);
    b.textContent = run ? t("ext_running") : t("ext_" + k);
  });
  let html = "";
  const rel = (ext.related || {}).result;
  if (rel) {
    html += `<h3 class="exth">${esc(t("ext_related"))} · ${rel.candidates.length}</h3>`
      + (rel.own_name_servers.length ? `<p class="sub">${esc(t("ext_ns", rel.own_name_servers.join(", ")))}</p>` : "")
      + `<div class="extlist">${rel.candidates.slice(0, 150).map(c => `<span class="tag" title="${esc(c.sources.join(", "))}">${esc(c.domain)}</span>`).join(" ")}</div>`
      + (rel.notes || []).map(n => `<p class="sub">${esc(n)}</p>`).join("");
  }
  const code = (ext.code || {}).result;
  if (code) {
    html += `<h3 class="exth">${esc(t("ext_code"))} · ${code.total_count}</h3>`
      + (code.hosts_found.length ? `<p class="sub">${esc(t("ext_hosts"))}: ${code.hosts_found.slice(0, 60).map(h => `<span class="tag">${esc(h)}</span>`).join(" ")}</p>` : "")
      + (code.items.length ? `<div class="tablewrap"><table><tr><th>Repo</th><th>${esc(t("ext_path"))}</th><th>${esc(t("ext_secrets"))}</th></tr>`
      + code.items.slice(0, 40).map(i => `<tr><td class="m"><span class="tag">${esc(i.provider || "github")}</span> ${esc(i.repo)}${i.own_org ? ` <span class="bdg good">org</span>` : ""}</td>
        <td class="m"><a href="${esc(i.url)}" target="_blank" rel="noopener noreferrer">${esc(i.path || (i.match === "repo-name" ? t("ext_repo_name") : i.repo))}</a></td>
        <td class="m">${i.secrets.length ? i.secrets.map(x => `<span class="bdg bad">${esc(x)}</span>`).join(" ") : "—"}</td></tr>`).join("")
      + `</table></div>` : "") + `<p class="sub">${(code.sources || []).map(s => esc(s.provider + ": " + s.status + (s.error ? " (" + s.error + ")" : ""))).join(" · ")}</p>`
      + `<p class="sub">${esc(code.note)}</p>`;
  }
  const cl = (ext.cloud || {}).result;
  if (cl) {
    html += `<h3 class="exth">${esc(t("ext_cloud"))} · ${cl.found.length} / ${cl.tried}</h3>`
      + (cl.found.length ? `<div class="tablewrap"><table><tr><th>${esc(t("ext_provider"))}</th><th>${esc(t("ext_name"))}</th><th>${esc(t("ext_state"))}</th></tr>`
        + cl.found.map(f => `<tr><td class="m">${esc(f.provider)}</td><td class="m">${esc(f.name)}</td><td class="m">${f.state === "public-listable"
          ? `<span class="bdg bad">${esc(t("ext_listable"))}${f.objects_listed != null ? " · " + f.objects_listed : ""}</span>` : esc(f.state)}</td></tr>`).join("") + "</table></div>" : "")
      + `<p class="sub">${esc(cl.note)}</p>`;
  }
  const ap = (ext.api || {}).result;
  if (ap) {
    html += `<h3 class="exth">${esc(t("ext_api"))} · ${ap.hosts_with_api} / ${ap.checked}</h3>`
      + `<p class="sub">${esc(t("ext_api_sum", ap.endpoints_total, ap.write_ops_total, ap.unauth_write_ops_total))}</p>`
      + (ap.hosts.length ? `<div class="tablewrap"><table><tr><th>Host</th><th>${esc(t("ext_api_surface"))}</th><th>${esc(t("ext_api_auth"))}</th></tr>`
        + ap.hosts.map(r => `<tr><td class="m">${esc(r.host)}</td><td class="m">${[
            r.openapi ? `OpenAPI ${esc(r.openapi.path)} · ${r.openapi.paths}/${r.openapi.write_ops}` : "", r.graphql ? `GraphQL ${esc(r.graphql.path)}` : "",
            r.oidc ? "OIDC" : "", r.jwks ? "JWKS" : "", r.sourcemap ? "source map" : ""].filter(Boolean).map(x => `<span class="tag">${x}</span>`).join(" ")}</td>
          <td class="m">${(r.auth_signals || []).map(esc).join("<br>") || "—"}${r.unauth_write_ops ? ` <span class="bdg bad">${r.unauth_write_ops}</span>` : ""}</td></tr>`).join("") + "</table></div>" : "")
      + `<p class="sub">${esc(ap.note)}</p>`;
  }
  const sc = (ext.supply || {}).result;
  if (sc) {
    const sri = sc.sri || {}, sw = sri.with || 0, st = sw + (sri.without || 0);
    html += `<h3 class="exth">${esc(t("ext_supply"))} · ${sc.analyzed} / ${sc.checked}</h3>`
      + `<p class="sub">${esc(t("ext_supply_sum", sc.third_parties_n, st ? Math.round(100 * sw / st) + "%" : "—", sc.libs.length, sc.lib_cves))}</p>`
      + (sc.unowned.length ? `<div class="tablewrap"><table><tr><th>⚑ ${esc(t("ext_supply_unowned"))}</th><th>${esc(t("ext_supply_state"))}</th><th>${esc(t("ext_supply_by"))}</th></tr>`
        + sc.unowned.map(u => `<tr><td class="m">${esc(u.host)}</td><td class="m"><span class="bdg bad">${esc(u.state)}</span> ${esc(u.evidence || "")}</td>
          <td class="m">${(u.referenced_by || []).map(esc).join("<br>")} <span class="muted">${(u.refs || []).map(esc).join(", ")}</span></td></tr>`).join("") + "</table></div>"
        : `<p class="sub">${esc(t("ext_supply_none"))}</p>`)
      + `<div class="extlist">${sc.third_parties.slice(0, 40).map(x => `<span class="tag" title="${esc((x.hosts || []).join(", "))}">${esc(x.name || x.reg)}${x.category ? " · " + esc(x.category) : ""} · ${x.hosts_n}</span>`).join(" ")}</div>`
      + (sc.libs.length ? `<div class="extlist">${sc.libs.map(x => `<span class="tag">${esc(x.name)} ${esc(x.version)} · ${x.hosts_n}</span>`).join(" ")}</div>` : "")
      + `<p class="sub">${esc(sc.note)}</p>`;
  }
  const rt = (ext.routing || {}).result;
  if (rt) {
    const c = rt.counts || {};
    html += `<h3 class="exth">${esc(t("ext_routing"))} · ${rt.prefixes_n}</h3>`
      + `<p class="sub">${esc(t("ext_routing_sum", rt.ips_checked, rt.prefixes_n, c.valid || 0, c.invalid || 0, c["not-found"] || 0, c.unknown || 0))}</p>`
      + (rt.ips_unknown ? `<p class="note warn">${esc(t("ext_routing_unk", rt.ips_unknown))}</p>` : "")
      + (rt.prefixes.length ? `<div class="tablewrap"><table><tr><th>${esc(t("ext_routing_prefix"))}</th><th>${esc(t("ext_routing_origin"))}</th><th>${esc(t("ext_routing_rpki"))}</th><th>${esc(t("ext_routing_flags"))}</th><th>${esc(t("ext_routing_hosts"))}</th></tr>`
        + rt.prefixes.map(p => `<tr><td class="m">${esc(p.prefix)}</td><td class="m">${(p.origins || []).map(a => "AS" + esc(a)).join(", ")}</td>
          <td class="m"><span class="bdg ${p.rpki === "invalid" ? "bad" : ""}">${esc(p.rpki)}</span></td>
          <td class="m">${(p.findings || []).map(f => `<span class="tag" title="${esc(fl(f, "evidence"))}">${esc(fl(f, "title"))}</span>`).join(" ") || "—"}</td>
          <td class="m">${(p.hosts || []).slice(0, 4).map(esc).join("<br>")}${(p.hosts || []).length > 4 ? ` <span class="muted">+${p.hosts.length - 4}</span>` : ""}</td></tr>`).join("") + "</table></div>"
        : `<p class="sub">${esc(t("ext_routing_none"))}</p>`)
      + `<p class="sub">${esc(rt.note)}</p>`;
  }
  const mb = (ext.mobile || {}).result;
  if (mb) {
    const chip = x => `<span class="tag">${esc(x)}</span>`;
    html += `<h3 class="exth">${esc(t("ext_mobile"))} · ${mb.android.length + mb.ios.length}</h3>`
      + `<p class="sub">${esc(t("ext_mobile_sum", mb.android.length, mb.ios.length, mb.name_matches.length))}</p>`
      + (mb.android.length || mb.ios.length ? `<div class="tablewrap"><table><tr><th>${esc(t("ext_mobile_android"))} / ${esc(t("ext_mobile_ios"))}</th><th>${esc(t("ext_hosts"))}</th><th>Store</th></tr>`
        + mb.android.map(a => `<tr><td class="m">${chip("Android")} ${esc(a.package)}</td><td class="m">${a.domains.map(esc).join(", ")}</td>
          <td class="m"><a href="${esc(a.play_url)}" target="_blank" rel="noopener noreferrer">Google Play</a> <span class="muted">${a.fingerprints.length} SHA-256</span></td></tr>`).join("")
        + mb.ios.map(a => { const s = a.store; return `<tr><td class="m">${chip("iOS")} ${esc(a.bundle_id)} <span class="muted">${a.team_ids.map(esc).join(", ")}</span></td><td class="m">${a.domains.map(esc).join(", ")}</td>
          <td class="m">${s ? `<a href="${esc(s.url)}" target="_blank" rel="noopener noreferrer">${esc(s.name)}</a> · ${esc(s.seller)} · ${esc(s.version)} · ${esc((s.updated || "").slice(0, 10))}` : "—"}</td></tr>`; }).join("")
        + "</table></div>" : `<p class="sub">${esc(t("ext_mobile_none"))}</p>`)
      + (mb.findings.length ? `<p class="sub"><b>${esc(t("ext_mobile_review"))}</b></p>` + mb.findings.map(f => `<p class="sub"><span class="bdg ${SEVCLS[f.severity] || ""}">${esc(f.severity)}</span> ${esc(fl(f, "title"))} <span class="muted">${esc(f.where)}</span></p>`).join("") : "")
      + (mb.name_matches.length ? `<div class="extlist">${mb.name_matches.map(m => `<span class="tag" title="${esc(t("ext_mobile_match") + ": " + m.keyword)}"><a href="${esc(m.url)}" target="_blank" rel="noopener noreferrer">${esc(m.name)}</a> · ${esc(m.seller)} · ${esc(t("ext_mobile_match"))}</span>`).join(" ")}</div>` : "")
      + `<p class="sub">${esc(mb.note)}</p>`;
  }
  const kt = (ext.kemtrail || {}).result;
  if (kt) html += `<h3 class="exth">${esc(t("ext_kemtrail"))}</h3><p class="sub">${esc(t("ext_kemtrail_sum", kt.scanned, kt.hosts_with_result))}</p><p class="sub">${esc(kt.note)}</p>`;
  const da = (ext.dnsactive || {}).result;
  if (da) {
    const sev = f => `<span class="bdg ${SEVCLS[f.severity] || ""}">${esc(f.severity)}</span>`;
    html += `<h3 class="exth">${esc(t("ext_dnsactive"))}</h3>`
      + da.domains.map(d => `<div class="tablewrap"><table><tr><th>${esc(d.domain)} · ${esc(t("da_ns"))}</th><th>${esc(t("da_axfr"))}</th><th>${esc(t("da_denial"))}</th><th>${esc(t("da_rec"))}</th></tr>`
        + d.nameservers.map(n => `<tr><td class="m">${esc(n.ns)} <span class="muted">${esc(n.ip)}</span></td>
          <td class="m">${esc((n.axfr || {}).status || "")}${(n.axfr || {}).status === "allowed" ? ` · ${n.axfr.records}${n.axfr.truncated ? "+" : ""} <span class="muted">${esc((n.axfr.sample || []).join(", "))}</span>` : ""}</td>
          <td class="m">${esc((n.denial || {}).type || "")}${(n.denial || {}).iterations !== undefined ? ` · it=${n.denial.iterations}` : ""}</td>
          <td class="m">${(n.recursion || {}).open ? `<span class="bdg bad">${esc(t("da_open"))}</span>` : (n.recursion || {}).answered ? "RA=" + ((n.recursion || {}).ra ? 1 : 0) : "—"}</td></tr>`).join("") + "</table></div>").join("")
      + da.resolvers.filter(r => (r.recursion || {}).open).map(r => `<p class="note warn">${esc(r.host)} (${esc(r.ip)}): ${esc(t("da_rec"))} ${esc(t("da_open"))}</p>`).join("")
      + (da.findings || []).map(f => `<p class="sub">${sev(f)} ${esc(!L().startsWith("hu") ? f.title_en : f.title)} – ${esc(!L().startsWith("hu") ? f.evidence_en : f.evidence)}</p>`).join("")
      + ((da.skipped || []).length ? `<p class="sub">${esc(t("da_skipped"))}: ${da.skipped.map(x => esc(x.target)).join(", ")}</p>` : "")
      + probeLog(da.log) + `<p class="sub">${esc(da.note || "")}</p>`;
  }
  const up = (ext.udp || {}).result;
  if (up) {
    html += `<h3 class="exth">${esc(t("ext_udp"))} · ${up.answered} / ${up.probed}</h3>`
      + (up.ips.length ? `<div class="tablewrap"><table><tr><th>${esc(t("udp_ip"))}</th><th>${esc(t("udp_ike"))}</th><th>${esc(t("udp_other"))}</th></tr>`
        + up.ips.map(r => `<tr><td class="m">${esc(r.ip)} <span class="muted">${esc((r.hosts || []).join(", "))}</span></td>
          <td class="m">${Object.entries(r.ike || {}).filter(([, v]) => v.answered).map(([p, v]) => `<span class="tag" title="${esc(v.why || "")}">${esc(p)} · ${esc(v.pq)}${v.dh ? " · " + esc(v.dh) : ""}</span>`).join(" ") || "—"}</td>
          <td class="m">${[(r.dns || {}).answered ? "DNS" : "", (r.ntp || {}).answered ? "NTP" : ""].filter(Boolean).map(x => `<span class="tag">${x}</span>`).join(" ") || "—"}</td></tr>`).join("") + "</table></div>"
        : `<p class="sub">${esc(t("udp_none"))}</p>`)
      + probeLog(up.log) + `<p class="sub">${esc(up.note || "")}</p>`;
  }
  const ed = (ext.edge || {}).result;
  if (ed) {
    html += `<h3 class="exth">${esc(t("ext_edge"))} · ${ed.edge_hosts}</h3>`
      + `<div class="extlist">${Object.entries(ed.providers).map(([k, v]) => `<span class="tag">${esc(k)} · ${v}</span>`).join(" ")}</div>`
      + (ed.origin_candidates.length ? `<div class="tablewrap"><table><tr><th>⚑ ${esc(t("ext_origin"))}</th><th>${esc(t("ext_edge_host"))}</th><th>${esc(t("ext_signals"))}</th><th>${esc(t("ext_scope"))}</th></tr>`
        + ed.origin_candidates.map(c => `<tr><td class="m">${esc(c.candidate)} <span class="muted">${esc((c.ips || []).join(", "))}</span></td><td class="m">${esc(c.edge_host)} <span class="muted">(${esc(c.provider)})</span></td>
          <td class="m">${c.signals.map(x => `<span class="tag">${esc(x)}</span>`).join(" ")}</td><td class="m">${esc(c.scope || "—")}</td></tr>`).join("") + "</table></div>" : "")
      + `<p class="sub">${esc(ed.note)}</p>`;
  }
  const bd = (ext.brandefense || {}).result;
  if (bd) {
    const inc = bd.incidents || {};
    const cnt = o => Object.entries(o || {}).map(([k, v]) => `<span class="tag">${esc(k)} · ${v.toLocaleString()}</span>`).join(" ");
    html += `<h3 class="exth">Brandefense · ${bd.hosts.length} ${esc(t("bd_hosts"))} · +${bd.added || 0}</h3>`
      + `<div class="extlist">${bd.hosts.map(h => `<span class="tag${h.state === "no-dns" ? " muted" : ""}" title="${esc(h.type + " · " + h.status + " · " + h.scope + " · " + t("bd_st_" + h.state))}">${esc(h.host)}</span>`).join(" ")}</div>`
      + `<p class="sub">${esc(t("bd_note", bd.assets_total, bd.foreign_domains))}</p>`
      + (inc.error ? `<p class="note warn">${esc(t("bd_inc"))}: ${esc(inc.error)}</p>`
        : `<h3 class="exth">${esc(t("bd_inc"))} · ${(inc.total || 0).toLocaleString()}${inc.partial ? " (" + esc(t("bd_partial")) + ")" : ""}</h3>`
          + `<p class="sub">${esc(t("bd_by_module"))}: ${cnt(inc.by_module)}</p><p class="sub">${esc(t("bd_by_severity"))}: ${cnt(inc.by_severity)}</p>`
          + `<p class="sub">${esc(t("bd_by_type"))}: ${cnt(inc.by_type)}</p><p class="sub">${esc(t("bd_by_status"))}: ${cnt(inc.by_status)}</p>`
          + `<p class="sub">${esc(t("bd_inc_note"))}</p>`);
  }
  ["related", "code", "cloud", "edge", "api", "supply", "routing", "mobile", "kemtrail", "dnsactive", "udp", "brandefense"].forEach(k => { if ((ext[k] || {}).status === "error") html += `<p class="note warn">${esc(t("ext_" + k))}: ${esc(ext[k].error || "error")}</p>`; });
  $("#extres").innerHTML = html;
}

async function startLookalike() {   // megtévesztő domainek (csak DNS)
  if (!current) return;
  $("#lkgo").disabled = true;
  try {
    const r = await fetch(`/api/scan/${current}/lookalike`, {method: "POST"});
    if (!r.ok) { const e = await r.json().catch(() => ({})); alert(e.detail || t("err_start")); $("#lkgo").disabled = false; return; }
    startPoll();
  } catch (e) { alert(t("err_start")); $("#lkgo").disabled = false; }
}

function renderLookalike(s) {
  const passiveDone = ["done", "error", "canceled"].includes(s.status);
  $("#lkcard").classList.toggle("hide", !passiveDone || s.status === "error" || (s.opts || {}).target_kind === "ip");
  const running = ["queued", "running"].includes(s.lk_status);
  $("#lkgo").disabled = running;
  $("#lkgo").textContent = running ? t("lk_running") + (s.lk_total ? ` ${s.lk_done}/${s.lk_total}` : "") : t("lk_go");
  const lk = s.lookalike;
  const box = $("#lkres");
  if (!lk || running) { box.innerHTML = ""; return; }
  if (lk.error) { box.innerHTML = `<p class="note warn">${esc(lk.error)}</p>`; return; }
  const rows = lk.registered || [];
  box.innerHTML = `<p class="sub">${esc(t("lk_sum", rows.length, lk.tried, lk.domain))}</p>` + (rows.length ? `<div class="tablewrap"><table>
    <tr><th>Domain</th><th>${esc(t("lk_kind"))}</th><th>A</th><th>MX</th></tr>` + rows.map(x => `<tr><td class="m">${esc(x.domain)}</td><td class="m">${esc(x.kind)}</td>
    <td class="m">${esc((x.a || []).join(", ") || "—")}</td><td class="m">${x.mx && x.mx.length ? `<span class="bdg warn">MX</span>` : "—"}</td></tr>`).join("") + "</table></div>" : "");
}

function renderSvc(s) {
  const passiveDone = ["done", "error", "canceled"].includes(s.status);
  $("#svccard").classList.toggle("hide", !passiveDone || s.status === "error");
  const running = ["queued", "running"].includes(s.svc_status);
  $("#svcgo").disabled = running;
  $("#svcgo").textContent = running ? t("svc_running") : (s.svc_status === "done" ? t("svc_done") + " · " + t("svc_go") : t("svc_go"));
  $("#svcprog").classList.toggle("hide", !running);
  if (running) {
    const fill = $("#vprogbar").querySelector("i");
    const pct = s.svc_total ? Math.round(s.svc_done / s.svc_total * 100) : 0;
    fill.style.width = pct + "%";
    $("#vstage").textContent = t("svc_scanning");
    $("#vprogtxt").textContent = `${s.svc_done || 0} / ${s.svc_total || 0}`;
  }
}

async function startDisco() {   // content discovery az élő hostokon
  if (!current) return;
  $("#discogo").disabled = true;
  try {
    const r = await fetch(`/api/scan/${current}/disco`, {method: "POST"});
    if (!r.ok) { const e = await r.json().catch(() => ({})); alert(e.detail || t("err_start")); $("#discogo").disabled = false; return; }
    startPoll();
  } catch (e) { alert(t("err_start")); $("#discogo").disabled = false; }
}

// „ajánlja fel, ha van értelme”: API-gateway / admin-termék / szokatlan web-port a leltárban
function discoWorthwhile() {
  const re = /tyk|kong|spring|actuator|wordpress|apigw|gateway|api-?gw|traefik|apisix|portal|admin|dashboard/i;
  return hosts.some(h => h.alive && (
    (h.svc || []).some(v => re.test(v.product || "")) ||
    (h.tech || []).some(x => re.test(x)) ||
    re.test(h.host) ||
    (h.ports || []).some(p => ![80, 443].includes(p.port) && (p.http || p.tls))
  ));
}

function renderDisco(s) {
  const passiveDone = ["done", "error", "canceled"].includes(s.status);
  $("#discocard").classList.toggle("hide", !passiveDone || s.status === "error");
  const running = ["queued", "running"].includes(s.disco_status);
  $("#discogo").disabled = running;
  $("#discogo").textContent = running ? t("disco_running") : (s.disco_status === "done" ? t("disco_done") + " · " + t("disco_go") : t("disco_go"));
  const hint = $("#disco-hint");
  const worth = s.disco_status === "none" && discoWorthwhile();
  hint.classList.toggle("hide", !worth);
  if (worth) hint.textContent = t("disco_suggest");
  $("#discocard").classList.toggle("suggest", worth);
  $("#discoprog").classList.toggle("hide", !running);
  if (running) {
    const fill = $("#dprogbar").querySelector("i");
    const pct = s.disco_total ? Math.round(s.disco_done / s.disco_total * 100) : 0;
    fill.style.width = pct + "%";
    $("#dstage").textContent = t("disco_scanning");
    $("#dprogtxt").textContent = `${s.disco_done || 0} / ${s.disco_total || 0}`;
  }
}

function renderSubdomains(s) {   // csak domain-leltárnál (hostlist) látható, a passzív után
  const isHostlist = s.opts && s.opts.target_kind === "hostlist";
  const passiveDone = ["done", "error", "canceled"].includes(s.status);
  $("#subcard").classList.toggle("hide", !isHostlist || !passiveDone || s.status === "error");
  const running = ["queued", "running"].includes(s.sub_status);
  $("#subgo").disabled = running;
  $("#subgo").textContent = running ? t("sub_running")
    : (s.sub_status === "done" ? t("sub_done") + " (+" + (s.sub_done || 0) + ") · " + t("sub_go") : t("sub_go"));
  $("#subprog").classList.toggle("hide", !running);
  if (running) {
    const fill = $("#sprogbar").querySelector("i");
    const indet = s.sub_stage === "enumerate" || !s.sub_total;
    $("#sprogbar").classList.toggle("indet", indet);
    const pct = s.sub_total ? Math.round(s.sub_done / s.sub_total * 100) : 0;
    fill.style.width = indet ? "35%" : pct + "%";
    $("#sstage").textContent = t(s.sub_stage === "resolve" ? "sub_resolving" : "sub_enumerating");
    $("#sprogtxt").textContent = `${s.sub_done || 0} / ${s.sub_total || 0}`;
  }
}

// A felső kontextus-sáv: mindig látszik, amíg egy vizsgálat be van töltve (indítva vagy history-ból nyitva),
// így egyértelmű, melyik célponttal dolgozol; a haladásjelző ebbe van beágyazva.
const KIND_CLS = {domain: "domain", hostlist: "list", ip: "ip"};
function renderProgress(s) {
  if (!current) { $("#ctxbar").classList.add("hide"); return; }
  $("#ctxbar").classList.remove("hide");
  const kind = (s.opts && s.opts.target_kind) || "domain";
  const kc = $("#ctxkind");
  kc.textContent = t("kind_" + kind) || kind;
  kc.className = "ctxkind k-" + (KIND_CLS[kind] || "domain");
  $("#ctxtarget").textContent = s.domain || "–";
  const live = hosts.filter(h => h.alive).length;
  const bits = [t("st_" + s.status) || s.status];
  if (hosts.length) bits.push(`${hosts.length} host · ${live} ${t("m_live").toLowerCase()}`);
  if (s.created) bits.push(new Date(s.created * 1000).toLocaleString(L()));
  if (s.started_by) bits.push(t("started_by") + ": " + s.started_by);
  $("#ctxmeta").textContent = bits.join(" · ");

  const running = ["queued", "running"].includes(s.status);
  $("#progwrap").classList.toggle("hide", !running && s.status !== "error");
  const stageKey = "stage_" + (s.stage || "queued");
  $("#stage").textContent = running ? t(stageKey) : t("st_" + s.status);
  const bar = $("#progbar"), fill = bar.querySelector("i");
  const indet = running && (!s.total || s.stage === "enumerate");
  bar.classList.toggle("indet", indet);
  if (indet) { fill.style.width = "35%"; $("#progtxt").textContent = t(stageKey); }
  else { const pct = s.total ? Math.round(s.done / s.total * 100) : (s.status === "done" ? 100 : 0); fill.style.width = pct + "%"; $("#progtxt").textContent = `${s.done || 0} / ${s.total || 0}`; }
  $("#scanmeta").textContent = s.note ? s.note : "";
  $("#cancel").classList.toggle("hide", !running);
  if (s.status === "error" && s.error) $("#scanmeta").textContent = s.error;
}

function renderActive(s) {
  const passiveDone = ["done", "error", "canceled"].includes(s.status);
  $("#activecard").classList.toggle("hide", !passiveDone || s.status === "error");
  // jelzés: ha a passzív csak az apexet találta / semmi sem él → DNS-brute kell (wildcard cert / nincs apex-rekord)
  const hint = $("#activehint");
  const notRun = !["queued", "running", "done"].includes(s.active_status);
  const liveCount = hosts.filter(h => h.alive).length;
  const sparse = hosts.length <= 1 || liveCount === 0;
  const isIp = s.opts && s.opts.target_kind === "ip";   // IP-célpontnál a DNS-brute értelmetlen
  const showHint = passiveDone && s.status === "done" && notRun && sparse && !isIp;
  if (hint) {
    hint.classList.toggle("hide", !showHint);
    if (showHint) {
      hint.textContent = t("active_hint");
      if (!bruteSuggested) { $("#brute").checked = true; bruteSuggested = true; }   // egyszer bepipáljuk
    }
  }
  const running = ["queued", "running"].includes(s.active_status);
  $("#activego").disabled = running;
  $("#activego").textContent = running ? t("active_running") : (s.active_status === "done" ? t("active_done") + " · " + t("active_go") : t("active_go"));
  $("#activeprog").classList.toggle("hide", !running);
  if (running) {
    const stageKey = "stage_" + (s.active_stage || "scan");
    $("#astage").textContent = t(stageKey);
    const fill = $("#aprogbar").querySelector("i");
    const pct = s.active_total ? Math.round(s.active_done / s.active_total * 100) : 0;
    fill.style.width = pct + "%";
    $("#aprogtxt").textContent = `${s.active_done || 0} / ${s.active_total || 0}`;
  }
}

// „kitett” = valóban kockázatos szolgáltatás (DB/admin/nyílt adattár) vagy sebezhetőség-találat.
// Egy sima nyitott port (pl. 22/SSH, 25/SMTP) önmagában NEM tesz egy hostot kitetté.
function hasSvc(h) { return !!(h.svc && h.svc.length); }
function svcNotable(h) { return !!(h.svc && h.svc.some(x => ["critical", "high"].includes(x.severity))); }
function supplyNotable(h) { return !!(((h.supply || {}).findings || []).some(x => ["critical", "high"].includes(x.severity))); }
function discoNotable(h) { return !!(h.disco && h.disco.some(x => ["critical", "high", "medium"].includes(x.severity))); }
function isExposed(h) { return !!((h.exposed_flags && h.exposed_flags.length) || (h.vuln && h.vuln.length) || (h.cve && h.cve.length) || svcNotable(h) || discoNotable(h) || supplyNotable(h)); }
function tkLabel(tk) {
  if (!tk.status) return tk.confirmed ? t("confirmed") : t("suspected");
  return tk.status.replace(/_/g, " ");
}
function hasTakeover(h) { return h.takeover && h.takeover.service; }

function renderStats() {
  const live = hosts.filter(h => h.alive).length;
  const tk = hosts.filter(hasTakeover).length;
  const openPorts = hosts.reduce((a, h) => a + (h.ports || []).length, 0);
  const exposed = hosts.filter(isExposed).length;
  const pqAssessed = hosts.filter(h => h.pq && h.pq.kex);
  const pqSafe = pqAssessed.filter(h => h.pq.kex.status === "pq").length;
  $("#stats").classList.remove("hide");
  const kp = (cls, f, tip, label, val) => `<div class="kpi stat ${cls}" data-f="${f}"${tip ? ` data-tip="${esc(tip)}"` : ""}><div class="v">${val}</div><div class="l">${label}</div></div>`;
  let html = kp("", "all", "", t("m_hosts"), hosts.length)
    + kp("ok", "live", "", t("m_live"), live)
    + kp(tk ? "bad" : "", "takeover", explainRec("takeover"), t("m_takeover"), tk)
    + kp(exposed ? "warn" : "", "exposed", "", t("m_exposed"), exposed)
    + kp("", "ports", "", t("m_ports"), openPorts);
  if (pqAssessed.length) {
    const cls = pqSafe === pqAssessed.length ? "ok" : pqSafe ? "warn" : "bad";
    html += kp(cls, "pq", explainRec("pq"), t("m_pq"), `${pqSafe}/${pqAssessed.length}`);
  }
  const cveHosts = hosts.filter(h => h.cve && h.cve.length).length;
  if (cveHosts) html += kp("bad", "cve", explainRec("cve"), t("m_cve"), cveHosts);
  const svcHosts = hosts.filter(hasSvc).length;
  if (svcHosts) html += kp(hosts.some(svcNotable) ? "warn" : "", "svc", "", t("m_svc"), svcHosts);
  $("#stats").innerHTML = html;
}

// csempe → szűrő
function setFilter(f) {
  liveFilter = f;
  document.querySelectorAll("#livefilter button").forEach(x => x.classList.toggle("on", x.dataset.v === f));
  renderHosts();
  $("#results").scrollIntoView({behavior: "smooth", block: "start"});
}
$("#stats").addEventListener("click", e => {
  const tile = e.target.closest(".stat[data-f]");
  if (tile) setFilter(tile.dataset.f);
});

function postCell(key, present, value) {
  const cls = present ? "good" : "warn";
  const state = present ? t("p_present") : t("p_missing");
  return `<div class="postcell ${cls}" data-tip="${esc(explainRec(key))}"><b>${t("p_" + key)}</b><span>${value || state}</span></div>`;
}

// CVE-azonosító + CISA KEV + FIRST EPSS jelzés (a CVE-fázis után)
function cvex(v) {
  if (!v.cve || v.cve === "—") return "";
  let s = " (" + esc(v.cve) + ")";
  if (v.kev) s += ` <span class="kev" title="${esc(t("kev_tip"))}">KEV</span>`;
  if (v.epss != null) s += ` <span class="epss" title="${esc(t("epss_tip"))}">EPSS ${Math.round(v.epss * 100)}%</span>`;
  return s;
}

// DNSSEC-algoritmusok röviden (KSK/ZSK + név + RSA-bit); ⚠ = elavult algoritmus vagy RSA <2048
function dnssecVal(p) {
  const keys = p.dnssec_keys || [], algs = p.dnssec_algs || [];
  const items = keys.length
    ? keys.map(k => `${k.role} ${k.name}${k.bits ? " " + k.bits : ""}${k.status !== "classical" ? " ⚠" : ""}`)
    : algs.map(a => a.name + (a.status !== "classical" ? " ⚠" : ""));
  return items.length ? esc(items.join(", ")) : "";
}

// E-mail/DNS tartalmi értékelés: területenként összecsukható, a legrosszabb szint a jelvényben (régi scannél a tárolt szövegekből)
const MP_AREAS = ["spf", "dmarc", "dkim", "mta_sts", "tls_rpt", "dnssec"];
function mailItems(p) {
  const m = p.mail && p.mail.items;
  if (m) return m;
  const out = [];
  const add = (id, level, hu, en) => out.push({id, level, hu, en});
  if (!p.spf) add("spf", "bad", "Nincs SPF-rekord.", "No SPF record.");
  else if (/\+all\b/i.test(p.spf)) add("spf", "bad", "Az SPF vége +all.", "SPF ends in +all.");
  else if (/\?all\b/i.test(p.spf)) add("spf", "warn", "Az SPF vége ?all.", "SPF ends in ?all.");
  else add("spf", "info", "SPF van (a lánc-ellenőrzéshez újraszkennelés kell).", "SPF present (rescan for the chain check).");
  const dm = /(?:^|;)\s*p=(\w+)/i.exec(p.dmarc || "");
  if (!p.dmarc) add("dmarc", "bad", "Nincs DMARC-rekord.", "No DMARC record.");
  else if (!dm) add("dmarc", "bad", "Nincs érvényes p=.", "No valid p=.");
  else if (dm[1].toLowerCase() === "none") add("dmarc", "warn", "DMARC p=none: csak monitoroz.", "DMARC p=none: monitoring only.");
  else add("dmarc", "ok", "DMARC kikényszerítve (p=" + dm[1] + ").", "DMARC enforced (p=" + dm[1] + ").");
  add("dkim", "info", (p.dkim || []).length ? "Selector(ek): " + p.dkim.join(", ") : "Nem találtunk selectort a kitalálható nevek között (ez nem bizonyíték).",
      (p.dkim || []).length ? "Selector(s): " + p.dkim.join(", ") : "No selector among guessable names (not proof of absence).");
  add("mta_sts", p.mta_sts ? "info" : "warn", p.mta_sts ? "MTA-STS TXT van (a policy-hoz újraszkennelés kell)." : "Nincs MTA-STS.",
      p.mta_sts ? "MTA-STS TXT present (rescan for the policy)." : "No MTA-STS.");
  add("tls_rpt", p.tls_rpt ? "info" : "info", p.tls_rpt ? "TLS-RPT van." : "Nincs TLS-RPT.", p.tls_rpt ? "TLS-RPT present." : "No TLS-RPT.");
  add("dnssec", "info", p.dnssec ? "DS van a szülőzónában." : "Nincs DNSSEC.", p.dnssec ? "DS in the parent zone." : "No DNSSEC.");
  return out;
}
function renderMailPosture(p) {
  const items = mailItems(p), box = $("#mailpost");
  const rank = {ok: 0, info: 1, warn: 2, bad: 3};
  const mark = {ok: "✓", warn: "⚠", bad: "✗", info: "ℹ"};
  const lbl = {ok: t("mp_ok"), info: "info", warn: t("mp_warn"), bad: t("mp_bad")};
  const html = MP_AREAS.map(a => {
    const its = items.filter(i => i.id === a);
    if (!its.length) return "";
    const w = its.reduce((x, i) => rank[i.level] > rank[x] ? i.level : x, "ok");
    const open = w === "warn" || w === "bad" ? " open" : "";
    return `<details class="mp-area"${open}><summary>${t("p_" + a)} <span class="mp-chip ${w}">${mark[w]} ${lbl[w]}</span></summary><ul>` +
      its.map(i => `<li class="${i.level}">${mark[i.level]} ${esc(LANG === "en" ? i.en : i.hu)}</li>`).join("") + `</ul></details>`;
  }).join("");
  box.innerHTML = html ? `<h3>${t("mp_title")}</h3>` + html : "";
  box.classList.toggle("hide", !html);
}

// Domain-metaadatok (security.txt, RDAP, CAA/DANE, SaaS): ugyanaz a területenkénti összecsukható lista; régi scannél nincs adat
const META_AREAS = ["sectxt", "registration", "caa", "dane", "saas"];
function renderMetaPosture(p) {
  const items = (p.meta && p.meta.items) || [], box = $("#metapost");
  const rank = {ok: 0, info: 1, warn: 2, bad: 3};
  const mark = {ok: "✓", warn: "⚠", bad: "✗", info: "ℹ"};
  const lbl = {ok: t("mp_ok"), info: "info", warn: t("mp_warn"), bad: t("mp_bad")};
  const html = META_AREAS.map(a => {
    const its = items.filter(i => i.id === a);
    if (!its.length) return "";
    const w = its.reduce((x, i) => rank[i.level] > rank[x] ? i.level : x, "ok");
    const open = w === "warn" || w === "bad" ? " open" : "";
    return `<details class="mp-area"${open}><summary>${t("pm_" + a)} <span class="mp-chip ${w}">${mark[w]} ${lbl[w]}</span></summary><ul>` +
      its.map(i => `<li class="${i.level}">${mark[i.level]} ${esc(LANG === "en" ? i.en : i.hu)}</li>`).join("") + `</ul></details>`;
  }).join("");
  box.innerHTML = html ? `<h3>${t("pm_title")}</h3>` + html : "";
  box.classList.toggle("hide", !html);
}

function renderPosture(s) {
  const p = s.posture;
  if (!p) { $("#posture").classList.add("hide"); return; }
  $("#posture").classList.remove("hide");
  const cells = [
    postCell("spf", !!p.spf_ok), postCell("dmarc", !!p.dmarc_ok),
    postCell("dkim", (p.dkim || []).length > 0, (p.dkim || []).join(", ")),
    postCell("caa", (p.caa || []).length > 0),
    postCell("mx", (p.mx || []).length > 0, (p.mx || []).length ? (p.mx.length + "×") : ""),
    postCell("ns", (p.ns || []).length > 0, (p.ns || []).length ? (p.ns.length + "×") : ""),
    postCell("mta_sts", !!p.mta_sts), postCell("tls_rpt", !!p.tls_rpt), postCell("bimi", !!p.bimi),
    postCell("dnssec", !!p.dnssec, dnssecVal(p)),
  ].join("");
  $("#postgrid").innerHTML = cells;
  renderMailPosture(p);
  renderMetaPosture(p);
  const wc = s.wildcard || [];
  const note = $("#wildcardnote");
  const dg = (p.delegation || []).map(d => `${d.kind.toUpperCase()} ${d.target} (${d.status.replace(/_/g, " ")})`).join("; ");
  note.textContent = (wc.length ? t("wildcard_warn", wc.join(", ")) : "") + (dg ? (wc.length ? " · " : "") + "NS/MX takeover: " + dg : "");
  note.classList.toggle("hide", !(wc.length || dg));
}

function matchFilter(h, q) {
  if (!q) return true;
  const asn = (h.ips_info || []).map(i => (i.asn || "") + " " + (i.org || "") + " " + (i.ptr || "")).join(" ");
  const hay = [h.host, (h.ips || []).join(" "), h.cname || "", asn,
               (h.ports || []).map(p => p.port + " " + (p.name || "")).join(" "), (h.tech || []).join(" ")].join(" ").toLowerCase();
  return hay.includes(q);
}

function hostClass(h) {
  if (hasTakeover(h)) return "takeover";
  if (!h.alive) return "dead";
  if (isExposed(h)) return "exposed";
  return "live";
}

function renderHosts() {
  const q = ($("#filter").value || "").trim().toLowerCase();
  let list = hosts.filter(h => matchFilter(h, q));
  if (liveFilter === "live") list = list.filter(h => h.alive);
  else if (liveFilter === "dead") list = list.filter(h => !h.alive);
  else if (liveFilter === "exposed") list = list.filter(isExposed);
  else if (liveFilter === "takeover") list = list.filter(hasTakeover);
  else if (liveFilter === "cve") list = list.filter(h => h.cve && h.cve.length);
  else if (liveFilter === "svc") list = list.filter(hasSvc);
  else if (liveFilter === "ports") list = list.filter(h => (h.ports || []).length);
  else if (liveFilter === "pq") list = list.filter(h => h.pq && h.pq.kex);
  else if (liveFilter === "sub") list = list.filter(h => h.from_sub);
  const rank = h => hasTakeover(h) ? 0 : isExposed(h) ? 1 : h.alive ? 2 : 3;
  list.sort((a, b) => rank(a) - rank(b) || a.host.localeCompare(b.host));
  const box = $("#hostlist");
  if (!list.length) { box.innerHTML = `<p class="empty" style="padding:14px">${hosts.length ? t("none") : t("no_hosts")}</p>`; return; }
  box.innerHTML = list.map(renderHostRow).join("");
}

function ipShort(h) {
  const info = (h.ips_info || [])[0];
  if (!info && (h.ips || []).length) return esc(h.ips[0]);
  if (!info) return "—";
  let s = esc(info.ip);
  if (info.asn) s += ` <span class="asn" data-tip="${esc(explainRec("asn"))}">AS${esc(info.asn)}${info.cc ? " " + esc(info.cc) : ""}</span>`;
  return s;
}

const SEVCLS = {critical: "bad", high: "bad", medium: "warn", low: "warn", info: ""};
function worstVuln(h) {
  const order = ["critical", "high", "medium", "low", "info"];
  const v = h.vuln || [];
  for (const s of order) if (v.some(x => x.severity === s)) return s;
  return null;
}
function badges(h) {
  let b = "";
  if (hasTakeover(h)) { const st = tkLabel(h.takeover); b += `<span class="bdg bad" data-tip="${esc(explainRec("takeover"))}">takeover: ${esc(h.takeover.service)} (${st})</span>`; }
  if (h.content_diff) { const cd = h.content_diff; b += `<span class="bdg ${cd.severity === "low" ? "warn" : ""}" data-tip="${esc(fl(cd, "evidence"))}">${esc(t("content_changed"))}</span>`; }
  (h.cve || []).forEach(v => { const c = cvex(v); b += `<span class="bdg ${SEVCLS[v.severity] || "bad"}" data-tip="${esc(fl(v, "evidence") || fl(v, "title"))}">${esc(v.severity)}: ${esc(fl(v, "title"))}${c}</span>`; });
  (h.vuln || []).forEach(v => { b += `<span class="bdg ${SEVCLS[v.severity] || ""}" data-tip="${esc(fl(v, "evidence") || fl(v, "title"))}">${esc(v.severity)}: ${esc(fl(v, "title"))}</span>`; });
  (h.svc || []).forEach(v => { const c = cvex(v); const vs = v.version ? " " + esc(v.version) : ""; b += `<span class="bdg ${SEVCLS[v.severity] || ""}" data-tip="${esc(fl(v, "evidence") || fl(v, "title"))}">${esc(v.product)}${vs}${c}</span>`; });
  (h.disco || []).filter(v => v.severity !== "info").forEach(v => { b += `<span class="bdg ${SEVCLS[v.severity] || ""}" data-tip="${esc(fl(v, "evidence") || fl(v, "title"))}">${esc(fl(v, "title"))}</span>`; });
  ((h.supply || {}).findings || []).filter(v => v.severity !== "info" && v.severity !== "low").forEach(v => { b += `<span class="bdg ${SEVCLS[v.severity] || ""}" data-tip="${esc(fl(v, "evidence") || fl(v, "title"))}">${esc(fl(v, "title"))}</span>`; });
  if (h.wildcard) b += `<span class="bdg" data-tip="${esc(explainRec("wildcard"))}">${t("wild")}</span>`;
  (h.exposed_flags || []).forEach(f => { b += `<span class="bdg warn" data-tip="${esc(explainRec("exposed"))}">${esc(f)}</span>`; });
  return b;
}

const PQ_VERDICT = {hybrid: {hu: "kvantum-biztos (hibrid)", en: "quantum-safe (hybrid)"},
                    classical: {hu: "klasszikus — HNDL-kockázat", en: "classical — HNDL risk"},
                    pq_supported: {hu: "támogatja, de nem ezt választja", en: "supported, but not selected"},
                    classical_negotiated: {hu: "klasszikus egyeztetve (PQ-támogatás nem eldönthető)", en: "classical negotiated (PQ support undetermined)"},
                    unknown: {hu: "nem eldönthető", en: "inconclusive"}};
const PQ_ADVICE = {
  no_pq: {hu: "Engedélyezd az X25519MLKEM768 csoportot (OpenSSL ≥ 3.5, friss nginx/Apache/Caddy/Go, vagy CDN/terheléselosztó beállítás).", en: "Enable the X25519MLKEM768 group (OpenSSL ≥ 3.5, current nginx/Apache/Caddy/Go, or a CDN/load-balancer setting)."},
  not_selected: {hu: "A szerver tud PQ-t, de a böngészőnek klasszikust választ: tedd az X25519MLKEM768-at a csoport-preferencia elejére (pl. nginx: ssl_ecdh_curve X25519MLKEM768:X25519).", en: "The server supports PQ but picks a classical group for browsers: put X25519MLKEM768 first in the group preference (e.g. nginx: ssl_ecdh_curve X25519MLKEM768:X25519)."},
  undecided: {hu: "A próba nem döntött el: WAF/IPS/terheléselosztó dobhatta a nagyobb (hibrid) ClientHello-t. Ellenőrizd a köztes eszközt, majd mérd újra.", en: "Inconclusive: a WAF/IPS/load balancer may drop the larger (hybrid) ClientHello. Check the middlebox and re-measure."},
  weak_cert: {hu: "Cseréld a tanúsítványt (RSA ≥ 2048 bit vagy ECDSA, SHA-256+ aláírás).", en: "Replace the certificate (RSA ≥ 2048 bit or ECDSA, SHA-256+ signature)."},
  ssh_no_pq: {hu: "Frissíts OpenSSH ≥ 9.0-ra (sntrup761x25519) vagy ≥ 9.9-re (mlkem768x25519-sha256), és tedd a KexAlgorithms elejére.", en: "Upgrade to OpenSSH ≥ 9.0 (sntrup761x25519) or ≥ 9.9 (mlkem768x25519-sha256) and put it first in KexAlgorithms."}};
// ---- TLS-posture (6b): protokoll, cipher, lánc, lejárat, HSTS, OCSP, újrahasznosítás – portonként egy sor ----
function tlsBlock(h) {
  const t0 = h.tls;
  if (!t0 || !t0.v) return "";
  const hu = L().startsWith("hu");
  const all = [t0, ...(t0.others || [])].filter(x => x && x.v);
  const rows = all.map(x => {
    const bad = [], tags = [];
    const c = x.cert || {}, ch = x.chain || {}, cs = x.cipher || {};
    if (x.max_version) tags.push(esc((hu ? "legfeljebb " : "max ") + x.max_version));
    const old = Object.entries(x.protocols || {}).filter(([, v]) => v).map(([k]) => k);
    if (old.length) bad.push((hu ? "elfogad: " : "accepts: ") + old.join(", "));
    if ((cs.weak || []).length) bad.push((hu ? "gyenge cipher: " : "weak cipher: ") + cs.weak.map(w => w.cipher).join(", "));
    if (cs.forward_secrecy === false) bad.push(hu ? "nincs FS" : "no FS");
    else if (cs.forward_secrecy) tags.push("FS");
    if (c.self_signed) bad.push(hu ? "önaláírt" : "self-signed");
    else if (ch.ok === false && ch.error) bad.push((hu ? "lánc: " : "chain: ") + ch.error);
    else if (ch.ok && c.key_alg) tags.push(hu ? "lánc rendben" : "chain OK");
    if (c.hostname_ok === false) bad.push(hu ? "hostnév nem egyezik" : "hostname mismatch");
    if (c.days_left != null) {
      const d = c.days_left;
      (d < 30 ? bad : tags).push(d < 0 ? (hu ? `${-d} napja lejárt` : `expired ${-d} d ago`) : (hu ? `${d} nap múlva jár le` : `expires in ${d} d`));
    }
    if (x.hsts) {
      if (x.hsts.present) tags.push(`HSTS ${x.hsts.max_age ?? "?"}${x.hsts.include_subdomains ? "+sub" : ""}${x.hsts.preload ? "+preload" : ""}`);
      else bad.push(hu ? "nincs HSTS" : "no HSTS");
    }
    if (x.ocsp_stapled === true) tags.push("OCSP stapling");
    else if (x.ocsp_stapled === false) tags.push(hu ? "nincs OCSP-stapling" : "no OCSP stapling");
    if (x.reuse) tags.push(hu ? `tanúsítvány ${x.reuse.hosts} hoston` : `cert on ${x.reuse.hosts} hosts`);
    const port = all.length > 1 && x.port ? `<span class="tag">${esc(String(x.port))}</span> ` : "";
    const st = x.starttls ? `<span class="tag">STARTTLS ${esc(x.starttls.toUpperCase())}</span> ` : "";
    return `${port}${st}${bad.map(b => `<span class="bdg warn">${esc(b)}</span>`).join(" ")} ${tags.map(g => `<span class="tag">${g}</span>`).join(" ")}`;
  });
  return `<div class="kv"><b>${hu ? "TLS-posture" : "TLS posture"}:</b> ${rows.join("<br>")}</div>`;
}

function ktBlock(h) {   // KEMtrail (opcionális mély PQ) – a saját pq-mérés mellett
  const ps = (h.kemtrail || {}).ports || [];
  if (!ps.length) return "";
  const rows = ps.map(x => `<span class="tag">${esc(String(x.port))}</span> <span class="bdg ${/^pq_/.test(x.kx_status) ? "good" : /classical_only/.test(x.kx_status) ? "warn" : ""}">${esc(x.kx_status.replace(/_/g, " "))}</span>`
    + (x.negotiated ? ` <span class="tag">${esc(x.negotiated)}</span>` : "") + (x.findings.length ? ` <span class="muted">${x.findings.map(f => esc(f.id)).join(", ")}</span>` : ""));
  return `<div class="kv"><b>${t("kt_title")}:</b> ${rows.join("<br>")}</div>`;
}

function pqBlock(pq) {
  // portonként egy sor: az első (443 előnyben) + pq.others
  const lang = L().startsWith("hu") ? "hu" : "en";
  const all = [pq, ...(pq.others || [])].filter(x => x && x.kex);
  const rows = all.map(x => {
    const k = x.kex || {}, c = x.cert || {};
    const cls = x.verdict === "hybrid" ? "good" : (x.verdict === "classical" || x.verdict === "pq_supported" || x.verdict === "classical_negotiated") ? "warn" : "";
    const vtxt = (PQ_VERDICT[x.verdict] || PQ_VERDICT.unknown)[lang];
    const parts = [];
    if (x.proto === "ssh") parts.push("SSH");
    else if (x.starttls) parts.push(`STARTTLS ${esc(x.starttls.toUpperCase())}`);
    if (k.group) parts.push(`${lang === "hu" ? "kulcscsere" : "key exchange"}: ${esc(k.group)}`);
    if (x.browser === "classical" && x.verdict !== "hybrid") parts.push(lang === "hu" ? "böngésző: klasszikus" : "browser: classical");
    if (x.ssh && x.ssh.pq_kex && x.ssh.pq_kex.length) parts.push(`${lang === "hu" ? "PQ kex" : "PQ kex"}: ${esc(x.ssh.pq_kex.join(", "))}${x.ssh.pq_first ? "" : (lang === "hu" ? " (nem elsődleges)" : " (not preferred)")}`);
    if (x.ssh && x.ssh.host_key_algorithms && x.ssh.host_key_algorithms.length) parts.push(`${lang === "hu" ? "host key" : "host key"}: ${esc(x.ssh.host_key_algorithms.slice(0, 4).join(", "))}`);
    if (k.tls) parts.push(`TLS ${esc(k.tls)}`);
    if (c.key_alg) parts.push(`cert: ${esc(c.key_alg)}${c.key_bits ? " " + c.key_bits : ""}`);
    if (c.sig_alg) parts.push(`${lang === "hu" ? "aláírás" : "signature"}: ${esc(c.sig_alg)}`);
    const weak = x.auth === "weak"
      ? ` <span class="bdg warn">${lang === "hu" ? "gyenge tanúsítvány" : "weak certificate"}</span>` : "";
    const port = all.length > 1 && x.port ? `<span class="tag">${esc(String(x.port))}</span> ` : "";
    return `${port}<span class="bdg ${cls}">${esc(vtxt)}</span>${weak} ${parts.map(p => `<span class="tag">${p}</span>`).join(" ")}`;
  });
  const adv = [...new Set(all.flatMap(x => x.advice || []))].filter(c => PQ_ADVICE[c]).map(c => esc(PQ_ADVICE[c][lang]));
  const fix = adv.length ? `<br><b>${lang === "hu" ? "Javítás" : "Fix"}:</b> ${adv.join(" ")} <a href="https://github.com/Nextron-Labs/KEMtrail/blob/main/docs/FINDINGS.md" target="_blank" rel="noopener">KEMtrail</a>` : "";
  return `<div class="kv" data-tip="${esc(explainRec("pq"))}"><b>${t("d_pq")}:</b> ${rows.join("<br>")}${fix}</div>`;
}

function portChip(p) {
  const cls = (!p.expected ? (p.name && /HTTP|HTTPS/i.test(p.name) ? "web" : "svc") : "exp") + (p.silent ? " silent" : "");
  const tip = explainPort(p.port, p.name) + (p.silent ? " — " + t("p_silent") : "");
  return `<span class="port ${cls}" data-tip="${esc(tip)}">${p.port}${p.name && p.name !== "?" ? " " + esc(p.name) : ""}</span>`;
}

// AI Recon hatókör-döntés + eredet (a szerver számolja: app/airecon/scope.py). A cím (title) az eredet-lista.
function scopeTag(h) {
  if (!h.scope) return "";
  const prov = (h.provenance || []).join(", ");
  const cls = h.scope === "active_allowed" ? "" : h.scope === "passive_only" ? " scope-passive" : " scope-review";
  return ` · <span class="subtag${cls}" title="${esc(t("scope_title"))}: ${esc(prov || "—")}">${esc(t("scope_" + h.scope))}</span>`;
}
function renderHostRow(h) {
  const ports = h.ports || [];
  const cls = hostClass(h);
  const liveLabel = hasTakeover(h) ? "takeover" : (cls === "exposed" ? t("exposed") : h.alive ? t("live_yes") : t("live_no"));
  const chips = ports.length ? ports.slice(0, 6).map(portChip).join("") + (ports.length > 6 ? `<span class="tag">+${ports.length - 6}</span>` : "") : "";
  const portHtml = (chips + badges(h)) || `<span class="empty" style="margin:0">—</span>`;   // portok + találat-badge-ek
  const open = ["cve", "svc", "exposed", "takeover"].includes(liveFilter) && (isExposed(h) || hasTakeover(h) || hasSvc(h)) ? " open" : "";
  return `<details class="hrow ${cls}"${open}>
    <summary>
      <span class="dot"></span>
      <span class="hname"><b>${esc(h.host)}</b><small>${liveLabel}${h.cname ? " · CNAME " + esc(h.cname) : ""}${h.source_brute ? " · brute" : ""}${h.from_sub ? ` · <span class="subtag">${t("sub_tag")}</span>` : ""}${h.found_by === "brandefense" ? ` · <span class="subtag" title="Brandefense">BD</span>` : ""}${scopeTag(h)}</small></span>
      <span class="hips">${ipShort(h)}</span>
      <span class="hports">${portHtml}</span>
      <span class="hcount">${ports.length || ""}</span>
    </summary>
    ${renderDetail(h)}
  </details>`;
}

function cveBlock(h) {
  if (!(h.cve && h.cve.length)) return "";
  const grp = (m, label) => {
    const items = h.cve.filter(v => (v.method || "version").replace("-distro", "") === m);
    if (!items.length) return "";
    return `<div class="kv"><b>${label}:</b> ` + items.map(v => {
      const c = cvex(v);
      return `<span class="bdg ${SEVCLS[v.severity] || "bad"}" data-tip="${esc(fl(v, "evidence"))}">${esc(v.severity)}: ${esc(fl(v, "title"))}${c}</span>`;
    }).join(" ") + "</div>";
  };
  return grp("version", t("d_cve_ver")) + grp("fingerprint", t("d_cve_fp"));
}

function svcBlock(h) {
  if (!(h.svc && h.svc.length)) return "";
  return `<div class="kv"><b>${t("d_svc")}:</b> ` + h.svc.map(v => {
    const c = cvex(v);
    const vs = v.version ? " " + esc(v.version) : "";
    return `<span class="bdg ${SEVCLS[v.severity] || ""}" data-tip="${esc(fl(v, "evidence") || fl(v, "title"))}">${esc(v.product)}${vs} — ${esc(fl(v, "title"))}${c}</span>`;
  }).join(" ") + "</div>";
}

function renderDetail(h) {
  const ipsTable = (h.ips_info && h.ips_info.length) ? `<div class="tablewrap"><table>
    <tr><th>IP</th><th data-tip="${esc(explainRec("ptr"))}">PTR</th><th data-tip="${esc(explainRec("asn"))}">ASN</th><th>Org</th><th>CC</th><th data-tip="${esc(explainRec("idb"))}">Shodan</th></tr>` +
    h.ips_info.map(i => `<tr><td class="m">${esc(i.ip)}</td><td class="m">${esc(i.ptr || "—")}</td>
      <td class="m">${i.asn ? "AS" + esc(i.asn) : "—"}</td><td class="m">${esc(i.org || "—")}</td><td class="m">${esc(i.cc || "—")}</td>
      <td class="m">${i.idb ? esc((i.idb.ports || []).join(", ") || "—") + ((i.idb.vulns || []).length ? ` · <span class="kev">${i.idb.vulns.length} CVE</span>` : "") : "—"}</td></tr>`).join("")
    + "</table></div>" : (h.ips || []).length ? `<div class="kv"><b>${t("d_ips")}:</b> ${esc(h.ips.join(", "))}</div>` : "";

  const tk = hasTakeover(h) ? `<div class="kv" data-tip="${esc(explainRec("takeover"))}"><b>${t("d_takeover")}:</b>
     ${esc(h.takeover.service)} → ${esc(h.takeover.cname)} · ${tkLabel(h.takeover)}${h.takeover.evidence ? " · " + esc(h.takeover.evidence) : ""}</div>` : "";
  const tech = (h.tech && h.tech.length) ? `<div class="kv"><b>${t("d_tech")}:</b> ${h.tech.map(x => `<span class="tag">${esc(x)}</span>`).join(" ")}</div>` : "";
  const fav = (h.favicon && h.favicon.hash != null) ? `<div class="kv" data-tip="${esc(explainRec("favicon"))}"><b>Favicon hash:</b> <code>${esc(h.favicon.hash)}</code>
     · <a href="https://www.shodan.io/search?query=${encodeURIComponent("http.favicon.hash:" + h.favicon.hash)}" target="_blank" rel="noopener noreferrer">Shodan</a></div>` : "";
  const exp = (h.exposed_flags && h.exposed_flags.length) ? `<div class="kv" data-tip="${esc(explainRec("exposed"))}"><b>${t("d_exposed")}:</b> ${h.exposed_flags.map(x => `<span class="tag san">${esc(x)}</span>`).join(" ")}</div>` : "";
  const vuln = (h.vuln && h.vuln.length) ? `<div class="kv"><b>${t("d_vuln")}:</b> ${h.vuln.map(v => `<span class="bdg ${SEVCLS[v.severity] || ""}" data-tip="${esc(fl(v, "evidence"))}">${esc(v.severity)}: ${esc(fl(v, "title"))}</span>`).join(" ")}</div>` : "";
  const cdiff = h.content_diff ? `<div class="kv" data-tip="${esc(explainRec("content_diff"))}"><b>${t("d_content_diff")}:</b>
     <span class="bdg ${h.content_diff.severity === "low" ? "warn" : ""}">${esc(fl(h.content_diff, "title"))}</span></div>` : "";
  const cve = cveBlock(h);
  const svc = svcBlock(h);
  const pq = (h.pq && h.pq.kex ? pqBlock(h.pq) : "") + ktBlock(h) + tlsBlock(h);
  const sans = (h.tls_sans && h.tls_sans.length) ? `<div class="kv"><b>${t("d_sans")}:</b> ${h.tls_sans.map(s => `<span class="tag san">${esc(s)}</span>`).join(" ")}</div>` : "";

  let portsTbl = "";
  if ((h.ports || []).length) {
    portsTbl = `<div class="tablewrap"><table>
      <tr><th>${t("t_port")}</th><th>${t("t_svc")}</th><th>${t("t_detail")}</th><th>${t("t_rtt")}</th></tr>` +
      h.ports.map(p => {
        const http = p.http || {}, tls = p.tls || {};
        let det = [];
        if (http.status) det.push(`HTTP ${http.status}`);
        if (http.server) det.push(esc(http.server));
        if (http.powered_by) det.push(esc(http.powered_by));
        if (http.title) det.push(`„${esc(http.title)}”`);
        if ((p.tech || []).length) det.push(esc(p.tech.join(", ")));
        if (tls.cn) det.push(`CN=${esc(tls.cn)}`);
        if (p.banner) det.push(esc(p.banner));
        return `<tr><td class="m" data-tip="${esc(explainPort(p.port, p.name))}">${p.port}</td><td class="m">${esc(p.name || "?")}</td>
          <td class="m">${det.join(" · ") || (p.silent ? `<span class="muted">${esc(t("p_silent"))}</span>` : "—")}</td><td class="m">${p.rtt_ms != null ? p.rtt_ms + " ms" : "—"}</td></tr>`;
      }).join("") + "</table></div>";
  }
  // domain-leltár: domainenként külön teljes passzív (aldomén-enumeráció) indítható
  const full = (!h.ip_target && /\./.test(h.host) && !/^\d+\.\d+\.\d+\.\d+$/.test(h.host))
    ? `<div class="kv"><button class="btn" type="button" data-fullscan="${esc(h.host)}">${t("d_fullscan")}</button></div>` : "";
  return `<div class="detail">
    <div class="kv">${h.cname ? `<span data-tip="${esc(explainRec("cname"))}"><b>${t("d_cname")}:</b> ${esc(h.cname)}</span>` : ""}
      <span><b>${t("d_source")}:</b> ${h.source_brute ? "brute" : "passzív"}</span></div>
    ${ipsTable}${tk}${cve}${svc}${vuln}${cdiff}${pq}${tech}${fav}${exp}${sans}${portsTbl}${full}</div>`;
}

async function startScanFor(host) {   // egy domain teljes passzív vizsgálata a leltárból
  clearImport();
  $("#domain").value = host;
  await startScan();
}
document.addEventListener("click", ev => {
  const b = ev.target.closest && ev.target.closest("[data-fullscan]");
  if (b) { ev.preventDefault(); startScanFor(b.dataset.fullscan); }
});

// ---- előzmények ----
async function loadHistory() {
  let d;
  try { d = await (await fetch("/api/scans", {cache: "no-store"})).json(); }
  catch (e) { return; }
  const box = $("#history");
  const scans = d.scans || [];
  if (!scans.length) { box.innerHTML = `<p class="empty">${t("hist_empty")}</p>`; return; }
  box.innerHTML = scans.map(s => {
    const when = new Date(s.created * 1000).toLocaleString(L());
    const act = s.active_status && s.active_status !== "none" ? " + " + t("phase_active") + " " + t("st_" + s.active_status) : "";
    return `<a href="#${s.id}" data-id="${s.id}">
      <span><b>${esc(s.domain)}</b> <span class="hd">· ${t("st_" + s.status)}${act} · ${s.n_live}/${s.n_hosts} ${t("m_live").toLowerCase()} · ${s.n_ports} ${t("m_ports").toLowerCase()}</span></span>
      <span class="hd">${when}${s.started_by ? " · " + t("started_by") + ": " + esc(s.started_by) : ""}</span>
      <button class="btn danger" type="button" data-del="${s.id}">✕</button></a>`;
  }).join("");
  box.querySelectorAll("a[data-id]").forEach(a => a.addEventListener("click", ev => { if (ev.target.dataset.del) return; ev.preventDefault(); openScan(a.dataset.id); }));
  box.querySelectorAll("button[data-del]").forEach(b => b.addEventListener("click", async ev => {
    ev.preventDefault(); ev.stopPropagation();
    if (!confirm(t("confirm_del"))) return;
    await fetch(`/api/scan/${b.dataset.del}`, {method: "DELETE"});
    if (current === b.dataset.del) resetView();
    loadHistory();
  }));
  markHistory();
}

async function openScan(id) {
  current = id; bruteSuggested = false;
  try { history.replaceState(null, "", `#${id}`); } catch (e) { /* no-op */ }
  $("#results").classList.remove("hide");
  $("#ctxbar").classList.remove("hide");
  markHistory();
  startPoll();
  window.scrollTo({top: 0, behavior: "smooth"});
}

// a betöltött (aktuális) history-sor kijelölése, hogy látsszon, melyik futásban vagyunk
function markHistory() {
  $$("#history a[data-id]").forEach(a => a.classList.toggle("sel", a.dataset.id === current));
}

function resetView() {
  current = null; stopPoll();
  ["results", "stats", "ctxbar", "posture", "scanpick", "activecard", "cvecard", "svccard", "extcard", "lkcard", "seocard", "subcard"].forEach(id => $("#" + id).classList.add("hide"));
  markHistory();
}

// ---- vezérlők ----
$("#go").addEventListener("click", startScan);
$("#domain").addEventListener("keydown", e => { if (e.key === "Enter") startScan(); });
$("#domain").addEventListener("input", () => { if (importedIps) clearImport(); });
$("#importbtn").addEventListener("click", () => $("#importfile").click());
$("#importfile").addEventListener("change", onImportFile);
$("#orgsearch").addEventListener("click", orgSearch);
$("#orgq").addEventListener("keydown", e => { if (e.key === "Enter") orgSearch(); });
$("#allgo").addEventListener("click", startAll);
$("#activego").addEventListener("click", startActive);
$("#cvego").addEventListener("click", startCve);
$("#svcgo").addEventListener("click", startSvc);
$("#discogo").addEventListener("click", startDisco);
$("#lkgo").addEventListener("click", startLookalike);
["related", "code", "cloud", "edge", "api", "supply", "routing", "mobile", "kemtrail", "dnsactive", "udp", "brandefense"].forEach(k => $("#ext-" + k).addEventListener("click", () => startExt(k)));
$("#ext-optin").addEventListener("change", () => renderExt(scan));
$("#seogo").addEventListener("click", startSeo);
$("#seoadd").addEventListener("click", addSeoUrl);
$("#seourl").addEventListener("keydown", e => { if (e.key === "Enter") { e.preventDefault(); addSeoUrl(); } });
$("#subgo").addEventListener("click", startSubdomains);
$("#filter").addEventListener("input", renderHosts);
$("#cancel").addEventListener("click", async () => { if (current) await fetch(`/api/scan/${current}/cancel`, {method: "POST"}); });
$("#newscan").addEventListener("click", () => { resetView(); try { history.replaceState(null, "", location.pathname); } catch (e) { /* no-op */ } $("#domain").focus(); });
$$(".langs button").forEach(b => b.addEventListener("click", () => { setLang(b.dataset.lang); if (current) { renderStats(); renderPosture(scan); renderHosts(); } loadHistory(); }));
$("#theme").addEventListener("click", () => { const r = document.documentElement, n = r.dataset.theme === "light" ? "dark" : "light"; r.dataset.theme = n; try { localStorage.setItem("theme", n); } catch (e) { /* no-op */ } });

applyStatic();
// a sticky kontextus-sáv a fejléc alá kerül; a fejléc magassága tördelődésnél változik, ezért mérjük
function setHeaderH() { const h = document.querySelector("header.top"); if (h) document.documentElement.style.setProperty("--hh", h.offsetHeight + "px"); }
setHeaderH();
addEventListener("resize", setHeaderH);
(async () => { try { const v = await (await fetch("/api/version", {cache: "no-store"})).json(); $("#ver").textContent = "v" + v.version + (v.build ? " · " + v.build : ""); BD_ON = !!v.brandefense; KT_ON = !!v.kemtrail; } catch (e) { /* no-op */ } })();
loadHistory();
const h = location.hash.replace("#", "");
if (/^([0-9a-f]{16}|ai-[0-9a-f]{10})$/.test(h)) openScan(h);

// ---------------------------------------------------------------- SEO / AI-láthatóság
let seoCands = null, seoCandKey = "", seoManual = [], seoChecked = null;

async function loadSeoCands(s) {
  const key = `${current}:${s.active_status}:${s.n_hosts}:${s.sub_status}`;
  if (key === seoCandKey) return;
  seoCandKey = key;
  try {
    const r = await fetch(`/api/scan/${current}/seo/candidates`);
    seoCands = r.ok ? await r.json() : {candidates: [], excluded: []};
  } catch (e) { seoCands = {candidates: [], excluded: []}; }
  if (seoChecked === null || !seoChecked.size) seoChecked = new Set(seoCands.candidates.filter(c => c.default).map(c => c.url));
  renderSeoCands();
}

function renderSeoCands() {
  if (!seoCands) return;
  const box = $("#seocands");
  const rows = seoCands.candidates.map(c => {
    const rs = (LANG === "en" ? c.reasons_en : c.reasons) || [];
    const mem = c.members && c.members.length ? ` <span class="muted">· ${t("seo_members")}: ${esc(c.members.slice(0, 4).join(", "))}${c.members.length > 4 ? "…" : ""}</span>` : "";
    return `<label class="seocand"><input type="checkbox" data-url="${esc(c.url)}"${seoChecked.has(c.url) ? " checked" : ""}>
      <span class="seoh">${esc(c.host)}</span><span class="tag">${c.score} ${t("seo_score")}</span>
      <span class="muted seor">${esc(rs.join(" · "))}</span>${mem}</label>`;
  });
  seoManual.forEach(u => rows.push(`<label class="seocand"><input type="checkbox" data-url="${esc(u)}"${seoChecked.has(u) ? " checked" : ""}><span class="seoh">${esc(u)}</span><span class="tag">${t("seo_manual")}</span></label>`));
  box.innerHTML = `<p class="sub">${t("seo_cands")}</p>` + (rows.length ? rows.join("") : `<p class="muted">${t("seo_nocands")}</p>`);
  box.querySelectorAll("input[data-url]").forEach(cb => cb.addEventListener("change", () => {
    if (cb.checked) seoChecked.add(cb.dataset.url); else seoChecked.delete(cb.dataset.url);
  }));
  const ex = seoCands.excluded || [];
  $("#seoexcl").classList.toggle("hide", !ex.length);
  $("#seoexcllist").innerHTML = ex.map(x => `<li><b>${esc(x.host)}</b> – ${esc(LANG === "en" ? x.why_en : x.why)}</li>`).join("");
  $("#seoexcl").querySelector("summary").textContent = `${t("seo_excl_sum")} (${ex.length})`;
}

function addSeoUrl() {
  let u = $("#seourl").value.trim();
  if (!u) return;
  if (!/^https?:\/\//i.test(u)) u = "https://" + u;
  try { const x = new URL(u); u = x.origin + (x.pathname || "/"); } catch (e) { alert(t("err_start")); return; }
  if (!seoManual.includes(u)) seoManual.push(u);
  seoChecked.add(u);
  $("#seourl").value = "";
  renderSeoCands();
}

async function startSeo() {
  if (!current) return;
  const full = [...(seoChecked || [])];
  if (!full.length) { alert(t("seo_none_sel")); return; }
  const max = (seoCands && seoCands.max_full) || 10, maxq = (seoCands && seoCands.max_quick) || 30;
  if (full.length > max) { alert(`${t("seo_too_many")}: ${full.length} / ${max}`); return; }
  const quick = $("#seoquick").checked && seoCands ? seoCands.candidates.map(c => c.url).filter(u => !full.includes(u)).slice(0, maxq) : [];
  $("#seogo").disabled = true;
  try {
    const r = await fetch(`/api/scan/${current}/seo`, {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({full, quick})});
    if (!r.ok) { const e = await r.json().catch(() => ({})); alert(e.detail || t("err_start")); $("#seogo").disabled = false; return; }
    $("#seoprog").classList.remove("hide");
    startPoll();
  } catch (e) { alert(t("err_start")); $("#seogo").disabled = false; }
}

function renderSeo(s) {
  const passiveDone = ["done", "error", "canceled"].includes(s.status);
  const show = passiveDone && s.status !== "error";
  $("#seocard").classList.toggle("hide", !show);
  if (!show) return;
  if (seoCandKey && !seoCandKey.startsWith(current + ":")) { seoChecked = null; seoManual = []; }
  loadSeoCands(s);
  const running = ["queued", "running"].includes(s.seo_status);
  $("#seogo").disabled = running;
  $("#seogo").textContent = running ? t("seo_running") : (s.seo_status === "done" ? t("seo_done") + " · " + t("seo_go") : t("seo_go"));
  $("#seoprog").classList.toggle("hide", !running);
  if (running) {
    const pct = s.seo_total ? Math.round(s.seo_done / s.seo_total * 100) : 0;
    $("#soprogbar").querySelector("i").style.width = pct + "%";
    $("#sostage").textContent = t("seo_scanning") + (s.seo_stage && s.seo_stage.includes(":") ? " · " + s.seo_stage.split(":")[1] : "");
    $("#soprogtxt").textContent = `${s.seo_done || 0} / ${s.seo_total || 0}`;
  }
  $("#seores").innerHTML = s.seo ? seoResultsHtml(s.seo) : "";
}

function seoFinding(f) {
  const ev = fl(f, "evidence");
  return `<li><span class="bdg ${SEVCLS[f.severity] || ""}">${esc(f.severity)}</span> ${esc(fl(f, "title"))}${ev ? ` <span class="muted">– ${esc(ev)}</span>` : ""}</li>`;
}

function seoResultsHtml(seo) {
  let h = "";
  (seo.sites || []).forEach(site => {
    const sc = site.score || {};
    const cls = sc.overall >= 85 ? "ok" : sc.overall >= 60 ? "warn" : "bad";
    const cats = Object.entries(sc.by_cat || {}).map(([k, v]) => `<span class="tag ${v >= 85 ? "" : v >= 60 ? "warn" : "bad"}">${t("seo_cat_" + k)} ${v}</span>`).join(" ");
    const fa = site.facts || {};
    const ff = (site.findings || []).filter(f => f.severity !== "info");
    const info = (site.findings || []).filter(f => f.severity === "info");
    const bots = fa.ai_bots ? `<details class="cveinfo"><summary>${t("seo_bots")}</summary><ul class="cveinfo-list">` +
      fa.ai_bots.robots.map(b => {
        const p = (fa.ai_bots.probes || []).find(x => x.bot === b.bot);
        return `<li><b>${esc(b.bot)}</b> (${esc(b.vendor)}, ${t("seo_p_" + b.purpose)}) – ${b.allowed ? t("seo_robots_ok") : t("seo_robots_no")}${p ? ` · HTTP ${esc(p.status)} · ${t("seo_v_" + p.verdict)}` : ""}</li>`;
      }).join("") + `</ul></details>` : "";
    h += `<div class="seosite"><div class="seohead"><b>${esc(site.final_url || site.url)}</b>
      ${sc.overall != null ? `<span class="bdg ${cls}">${sc.overall} / 100</span>` : ""}
      <span class="muted">${fa.words_nojs != null ? esc(fa.words_nojs) + " " + t("seo_words") + " · " : ""}${site.requests || 0} ${t("seo_req")}</span></div>
      ${site.error ? `<p class="bad">${esc(site.error)}</p>` : ""}
      <div class="seocats">${cats}</div>
      <p class="sub">${t("seo_findings")}</p>
      <ul class="seofind">${ff.length ? ff.map(seoFinding).join("") : `<li class="muted">${t("seo_nofind")}</li>`}${info.map(seoFinding).join("")}</ul>
      ${bots}</div>`;
  });
  if ((seo.quick || []).length) {
    h += `<div class="seosite"><div class="seohead"><b>${t("seo_quick_res")}</b></div><ul class="seofind">` +
      seo.quick.map(q => {
        const fa = q.facts || {};
        const issues = (q.findings || []).map(f => esc(fl(f, "title"))).join(" · ");
        return `<li><b>${esc(q.final_url || q.url)}</b> <span class="muted">HTTP ${esc(fa.status ?? fa.error ?? "?")} · ${esc(fa.title || "–")} · ${esc(fa.words_nojs ?? "?")} ${t("seo_words")}</span>${issues ? ` – <span class="warn">${issues}</span>` : ""}</li>`;
      }).join("") + `</ul></div>`;
  }
  if (h) h += `<p class="muted seonote">${t("seo_notmeasured")}</p>`;
  return h;
}
