"""Exportformátumok: olvasható Markdown-jelentés és tiszta, hosztonként csoportosított JSON.

Cél: az egy hoszthoz tartozó adatok (DNS, hálózat/ASN, portok, technológia, kitettség, sebezhetőség,
takeover) jól elkülönítve, átlátható szekciókban jelenjenek meg — ne egy lapos, ismétlődő táblában.
"""
from __future__ import annotations

import html
import io
import time

from app import ipgroup

E = html.escape

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _ai_inline(s: str) -> str:
    """Escape + **félkövér** és `kód` (az AI-összefoglaló Markdownja)."""
    import re
    s = E(s)
    s = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", s)
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", s)


def _ai_blocks(md: str) -> list[tuple[str, str]]:
    """Egyszerű Markdown → (fajta, szöveg) blokkok: h (cím), li (felsorolás), p (bekezdés). Táblázatot sorként hagy."""
    out = []
    for raw in (md or "").splitlines():
        line = raw.strip()
        if not line or set(line) <= {"-", "|", ":", " "}:
            continue
        if line.startswith("#"):
            out.append(("h", line.lstrip("#").strip()))
        elif line[:2] in ("- ", "* ") or (line[:1].isdigit() and ". " in line[:4]):
            out.append(("li", line[2:].strip() if line[:2] in ("- ", "* ") else line.split(". ", 1)[1]))
        else:
            out.append(("p", line.strip("|").replace(" | ", " · ") if line.startswith("|") else line))
    return out


def _has_ai(scan: dict) -> bool:
    ai = scan.get("ai") or {}
    return bool(ai.get("summary") or ai.get("conclusions"))


def _ai_conclusions(ai: dict, hosts: list[dict] | None = None) -> list[dict]:
    """Az ügynök következtetései IP-szinten összevonva (egy IP sok nevén ugyanaz a lelet egy sor)."""
    return ipgroup.rollup(ai.get("conclusions") or [], hosts or [], per_ip=True)


def _who(f: dict, lang: str) -> str:
    """Összevont sor „kié”: egy névnél a név, többnél „1 IP · 150 név (a, b, c +147)”."""
    if len(f.get("names") or []) <= 1:
        return str(f.get("host") or "")
    return f"{ipgroup.label(f, lang)} ({ipgroup.sample(f)})"


_GRP = {"hu": ("Leletek IP szerint összevonva", "Ugyanaz a lelet egy sorban, akárhány hostnév mutat ugyanarra az IP-re.",
               ("Súlyosság", "Lelet", "Érintett", "IP", "Nevek")),
        "en": ("Findings grouped by IP", "One row per finding, however many hostnames point to the same IP.",
               ("Severity", "Finding", "Affected", "IP", "Names"))}


def _grouped(hosts: list[dict], lang: str, cvefilter: str | None = None) -> list[dict]:
    """A szkenner-leletek (kitettség, CVE, kitett eszköz; info nélkül) leletenként összevonva.
    `cvefilter` nem None → csak a szűrőnek megfelelő CVE-k (a CVE-fókuszú riporthoz)."""
    items = []
    for h in hosts:
        for kind in (("cve",) if cvefilter is not None else ("vuln", "cve", "svc")):
            for v in h.get(kind) or []:
                if v.get("severity") == "info" or (cvefilter is not None and not _cve_match(v, cvefilter)):
                    continue
                items.append({"host": h["host"], "kind": kind, "id": v.get("id"), "severity": v.get("severity"),
                              "cve": v.get("cve"), "title": _fl(v, lang, "title"), **({"kev": True} if v.get("kev") else {})})
    return ipgroup.rollup(items, hosts)


def _grouped_html(rows: list[dict], lang: str) -> str:
    if not rows:
        return ""
    title, note, cols = _GRP.get(lang, _GRP["hu"])
    h = [f'<h2>{E(title)} ({len(rows)})</h2><p class="meta">{E(note)}</p><table class="t grp"><tr>'
         + "".join(f"<th>{E(c)}</th>" for c in cols) + "</tr>"]
    for r in rows:
        ips = ", ".join(r["ips"][:3]) + (f" +{len(r['ips']) - 3}" if len(r["ips"]) > 3 else "")
        h.append(f'<tr><td><span class="sev {E(r.get("severity") or "info")}">{E(r.get("severity") or "")}</span></td>'
                 f'<td>{E(r.get("title") or r.get("id") or "")}{E(_cvetxt(r))}</td>'
                 f'<td>{E(ipgroup.label(r, lang) if len(r["names"]) > 1 else r["host"])}</td>'
                 f'<td><code>{E(ips or "—")}</code></td><td>{E(ipgroup.sample(r))}</td></tr>')
    h.append("</table>")
    return "".join(h)


def _grouped_md(rows: list[dict]) -> list[str]:
    if not rows:
        return []
    title, note, cols = _GRP["hu"]
    L = [f"## {title} ({len(rows)})", "", f"*{note}*", "", "| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for r in rows:
        ips = ", ".join(r["ips"][:3]) + (f" +{len(r['ips']) - 3}" if len(r["ips"]) > 3 else "")
        cell = lambda x: str(x).replace("|", "\\|")  # noqa: E731
        L.append(f"| {r.get('severity')} | {cell((r.get('title') or r.get('id') or '') + _cvetxt(r))}"
                 f" | {ipgroup.label(r) if len(r['names']) > 1 else r['host']}"
                 f" | `{ips or '—'}` | {cell(ipgroup.sample(r))} |")
    L.append("")
    return L


def _cov_html(m: dict | None, en: bool) -> str:
    """Lefedettségi mátrix (host × ellenőrzés): összesítő tábla + a rések hostonként."""
    if not m or not m.get("rows"):
        return ""
    from app.airecon import coverage as C
    head = "".join(f"<th>{E(x)}</th>" for x in C.TABLE_HEAD)
    body = "".join("<tr><td>" + "</td><td>".join(E(str(x)) for x in r) + "</td></tr>" for r in C.table_rows(m))
    gaps = C.gap_rows(m)
    g = ("<ul class=\"ai-cov-gaps\">" + "".join(f"<li><b>{E(h)}</b> — {E(t)}</li>" for h, t in gaps) + "</ul>") if gaps else ""
    return (f'<h3>{"Coverage" if en else "Lefedettség"} ({m.get("n_hosts", len(m["rows"]))} {"hosts" if en else "host"})</h3>'
            f'<table class="ai-cov"><tr>{head}</tr>{body}</table>{g}')


def _ai_html(ai: dict | None, lang: str, hosts: list[dict] | None = None) -> str:
    if not ai or not (ai.get("summary") or ai.get("conclusions")):
        return ""
    en = lang == "en"
    h = [f'<section class="ai-sec"><h2>{"AI Recon assessment" if en else "AI Recon elemzés"}</h2>'
         f'<p class="meta">{E(ai.get("model") or "")} · USD {float(ai.get("spent_usd") or 0):.2f} · '
         f'{"report language: English" if en else "a riport angol nyelvű"}'
         + (f' · {"clean run (no earlier-run carry-over)" if en else "tiszta futás (nincs átvétel korábbi futásokból)"}'
            if (ai.get("opts") or {}).get("clean") else "") + '</p>']
    concl = _ai_conclusions(ai, hosts)
    if concl:
        h.append(f'<h3>{"Conclusions" if en else "Következtetések"} ({len(concl)})</h3><ul class="ai-concl">')
        for f in concl:
            h.append(f'<li><span class="sev {E(f.get("severity") or "info")}">{E(f.get("severity") or "info")}</span> '
                     f'<b>{E(_who(f, lang))}</b> — {E(f.get("title") or "")}'
                     + (f'<br><small>{E(f.get("evidence") or "")}</small>' if f.get("evidence") else "")
                     + (f'<br><small>ref: {E(", ".join(map(str, f["evidence_ids"])))}</small>' if f.get("evidence_ids") else "")
                     + "</li>")
        h.append("</ul>")
    h.append(_cov_html(ai.get("coverage"), en))
    ul = False
    for kind, text in _ai_blocks(ai.get("summary") or ""):
        if kind == "li" and not ul:
            h.append("<ul>"); ul = True
        if kind != "li" and ul:
            h.append("</ul>"); ul = False
        h.append({"h": "<h3>{}</h3>", "li": "<li>{}</li>", "p": "<p>{}</p>"}[kind].format(_ai_inline(text)))
    if ul:
        h.append("</ul>")
    h.append("</section>")
    return "".join(h)


def _ai_md(ai: dict | None, hosts: list[dict] | None = None) -> list[str]:
    if not ai or not (ai.get("summary") or ai.get("conclusions")):
        return []
    L = ["## AI Recon elemzés", "", f"*{ai.get('model') or ''} · USD {float(ai.get('spent_usd') or 0):.2f}"
         + (" · tiszta futás" if (ai.get("opts") or {}).get("clean") else "") + "*", ""]
    concl = _ai_conclusions(ai, hosts)
    if concl:
        L += ["### Következtetések", ""]
        L += [f"- **[{f.get('severity')}]** `{_who(f, 'hu')}` — {f.get('title')}" for f in concl]
        L.append("")
    m = ai.get("coverage")
    if m and m.get("rows"):
        from app.airecon import coverage as C
        L += ["### Lefedettség", "", "| " + " | ".join(C.TABLE_HEAD) + " |", "|" + "---|" * len(C.TABLE_HEAD)]
        L += ["| " + " | ".join(str(x) for x in r) + " |" for r in C.table_rows(m)] + [""]
        L += [f"- `{h}` — {t}" for h, t in C.gap_rows(m)] + [""]
    if ai.get("summary"):
        L += [ln.replace("# ", "### ", 1) if ln.startswith("# ") or ln.startswith("## ") else ln
              for ln in ai["summary"].splitlines()]
        L.append("")
    return L


def _status(h: dict) -> str:
    if h.get("takeover") and h["takeover"].get("service"):
        return "takeover"
    if (h.get("exposed_flags") or h.get("vuln") or h.get("cve")
            or any(v.get("severity") in ("critical", "high") for v in (h.get("svc") or []))
            or any(v.get("severity") in ("critical", "high", "medium") for v in (h.get("disco") or []))
            or any(v.get("severity") in ("critical", "high") for v in ((h.get("supply") or {}).get("findings") or []))):
        return "exposed"
    return "live" if h.get("alive") else "dead"


def _fmt_dt(epoch) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(epoch))
    except Exception:  # noqa: BLE001
        return "-"


def _host_clean(h: dict) -> dict:
    """Egy host adatai tiszta, csoportosított szerkezetben (JSON-exporthoz)."""
    net = []
    for i in h.get("ips_info", []) or [{"ip": ip} for ip in h.get("ips", [])]:
        net.append({k: i.get(k) for k in ("ip", "ptr", "asn", "org", "cc", "prefix") if i.get(k) is not None})
    ports = []
    for p in h.get("ports", []):
        rec = {"port": p["port"], "service": p.get("name"), "expected": p.get("expected", False)}
        if p.get("silent"):
            rec["silent"] = True
        if p.get("rtt_ms") is not None:
            rec["rtt_ms"] = p["rtt_ms"]
        if p.get("http"):
            http = p["http"]
            rec["http"] = {k: http[k] for k in ("status", "server", "powered_by", "title") if http.get(k)}
        if p.get("tls"):
            tls = p["tls"]
            rec["tls"] = {k: tls[k] for k in ("cn", "sans", "expires") if tls.get(k)}
        if p.get("banner"):
            rec["banner"] = p["banner"]
        if p.get("tech"):
            rec["tech"] = p["tech"]
        ports.append(rec)
    out = {
        "host": h["host"],
        "status": _status(h),
        "dns": {
            "a": h.get("v4", []), "aaaa": h.get("v6", []),
            "cname": h.get("cname"), "wildcard": bool(h.get("wildcard")),
            "source": "brute" if h.get("source_brute") else "passive",
        },
        "network": net,
        "ports": ports,
    }
    if h.get("tech"):
        out["technologies"] = h["tech"]
    if h.get("exposed_flags"):
        out["exposure"] = h["exposed_flags"]
    if h.get("vuln"):
        out["vulnerabilities"] = h["vuln"]
    if h.get("cve"):
        cves = h["cve"]
        out["known_cves"] = {
            "by_version": [v for v in cves if (v.get("method") or "version") in ("version", "version-distro")],
            "by_fingerprint": [v for v in cves if v.get("method") == "fingerprint"],
        }
    if h.get("svc"):
        out["exposed_tools"] = h["svc"]
    if h.get("disco"):
        out["content_discovery"] = h["disco"]
    if (h.get("supply") or {}).get("status") == "ok":
        out["supply_chain"] = _supply_clean(h["supply"])
    if h.get("takeover") and h["takeover"].get("service"):
        out["takeover"] = h["takeover"]
    if h.get("content_diff"):
        out["content_diff"] = h["content_diff"]
    if h.get("pq") and h["pq"].get("kex"):
        pq = h["pq"]
        out["quantum"] = [{"port": x.get("port"), "verdict": x.get("verdict"), "auth": x.get("auth"),
                           "key_exchange": x.get("kex"), "certificate": x.get("cert"),
                           **{k: x[k] for k in ("proto", "starttls", "browser", "ssh", "note", "advice") if x.get(k)}}
                          for x in _pq_ports(pq)]
    if (h.get("kemtrail") or {}).get("ports"):
        out["quantum_kemtrail"] = h["kemtrail"]["ports"]      # opcionális külső eszköz (KEMtrail), a `quantum` mellett
    if h.get("tls"):
        from . import tlsposture
        out["tls_posture"] = [tlsposture.compact(x) for x in tlsposture.tls_ports(h)]
    if h.get("tls_sans"):
        out["tls_sans"] = h["tls_sans"]
    return out


def _supply_clean(sp: dict) -> dict:
    """A host `supply` rekordja az exportba: a belső `ext_hosts` nélkül, a CSP-ből csak a célok és a gyengeségek."""
    csp = sp.get("csp") or {}
    return {"page": sp.get("page"), "third_parties": sp.get("third_parties") or [], "first_party_refs": sp.get("first_party"),
            "sri": sp.get("sri"), "libraries": sp.get("libs") or [], "saas_endpoints": sp.get("saas") or [],
            "csp": {k: csp[k] for k in ("present", "report_only", "script", "connect", "frame", "wildcards", "weak") if k in csp},
            "unowned_references": sp.get("unowned") or [], "findings": sp.get("findings") or [],
            "library_cves": [{k: v.get(k) for k in ("cve", "severity", "product", "kev", "epss", "cvss")} for v in sp.get("cve") or []]}


def build_json(scan: dict, hosts: list[dict]) -> dict:
    """Tiszta, csoportosított JSON: scan-meta + posture + hostonkénti blokkok."""
    return {
        "scan": {
            "domain": scan.get("domain"),
            "id": scan.get("id"),
            "created": _fmt_dt(scan.get("created")),
            "finished": _fmt_dt(scan.get("finished")) if scan.get("finished") else None,
            "version": scan.get("version"),
            "build": scan.get("build"),
            "passive_status": scan.get("status"),
            "active_status": scan.get("active_status"),
            "counts": {"hosts": scan.get("n_hosts", 0), "live": scan.get("n_live", 0),
                       "open_ports": scan.get("n_ports", 0)},
        },
        "dns_posture": scan.get("posture"),
        "dns_posture_assessment": [{"area": a, "level": lv, "text": tx} for a, lv, tx in _mail_lines(scan.get("posture") or {}, "en")],
        "domain_meta_assessment": [{"area": a, "level": lv, "text": tx} for a, lv, tx in _meta_lines(scan.get("posture") or {}, "en")],
        "wildcard_ips": scan.get("wildcard") or [],
        "seo": scan.get("seo"),
        **({"supply_chain": {k: v for k, v in sc.items() if k != "hosts"}}
           if (sc := ((scan.get("ext") or {}).get("supply") or {}).get("result")) else {}),
        **({"routing": rt} if (rt := ((scan.get("ext") or {}).get("routing") or {}).get("result")) else {}),
        **({"mobile_apps": mb} if (mb := ((scan.get("ext") or {}).get("mobile") or {}).get("result")) else {}),
        **{k: ex["result"] for k, key in (("dns_active", "dnsactive"), ("udp_probes", "udp"))
           if (ex := (scan.get("ext") or {}).get(key) or {}).get("result")},
        **({"ai_recon": scan["ai"]} if scan.get("ai") else {}),
        "hosts": [_host_clean(h) for h in hosts],
    }


# ---------------- SEO / AI-láthatóság (domain-szintű fázis) ----------------
_SEO_T = {
    "hu": {"h": "SEO / AI-láthatóság", "quick": "Gyors átfutás", "score": "pontszám", "words": "szó JS nélkül",
           "none": "nincs találat", "cats": {"access": "Elérés", "redirect": "Átirányítás", "canonical": "Canonical",
           "meta": "Meta", "content": "Tartalom", "schema": "Strukt. adat", "i18n": "Nyelvek", "images": "Képek", "ai": "AI"},
           "nm": "Kívülről nem mérhető: indexelt oldalak, helyezések/CTR (Search Console), backlinkek, Google Business Profile, valódi AI-idézettség, tényleges botforgalom."},
    "en": {"h": "SEO / AI visibility", "quick": "Quick pass", "score": "score", "words": "words without JS",
           "none": "no findings", "cats": {"access": "Access", "redirect": "Redirects", "canonical": "Canonical",
           "meta": "Meta", "content": "Content", "schema": "Struct. data", "i18n": "Languages", "images": "Images", "ai": "AI"},
           "nm": "Not measurable from outside: indexed pages, rankings/CTR (Search Console), backlinks, Google Business Profile, real AI citations, actual bot traffic."},
}



def _cvetxt(v: dict) -> str:
    """„ (CVE-…) · KEV · EPSS 97%” – a CVE-azonosító, és ha van, a CISA KEV és a FIRST EPSS jelzés."""
    if not v.get("cve") or v["cve"] == "—":
        return ""
    out = f" ({v['cve']})"
    if v.get("kev"):
        out += " · KEV"
    if v.get("epss") is not None:
        out += f" · EPSS {round(float(v['epss']) * 100)}%"
    return out


def _supply_lines(sc: dict, en: bool) -> list[str]:
    """Ellátási lánc térkép (domain-szintű összesítés) a riport szöveges soraiban."""
    sri = sc.get("sri") or {}
    rate = f"{round(100 * sri['rate'])}%" if sri.get("rate") is not None else "—"
    out = [("Supply chain" if en else "Ellátási lánc") + f" ({sc['analyzed']}/{sc['checked']} " + ("hosts" if en else "host") + f", {sc['third_parties_n']} "
           + ("third parties" if en else "harmadik fél") + f", SRI {rate} ({sri.get('with', 0)}/{sri.get('with', 0) + sri.get('without', 0)}), "
           + f"{len(sc['libs'])} " + ("versioned libraries" if en else "verziós könyvtár") + f", {sc['lib_cves']} CVE): "
           + ", ".join(f"{t['name'] or t['reg']} ({t['hosts_n']})" for t in sc["third_parties"][:15])]
    if sc.get("unowned"):
        out.append(("⚑ Unowned external references (whoever acquires the domain can run code on the target): " if en
                    else "⚑ Gazdátlan külső hivatkozások (aki a domaint megszerzi, kódot futtathat a célon): ")
                   + "; ".join(f"{u['host']} [{u['state']}] ← {', '.join(u.get('referenced_by', [])[:4])}" for u in sc["unowned"][:15]))
    if sc.get("libs"):
        out.append(("Libraries by URL version: " if en else "Könyvtárak az URL-ből: ")
                   + ", ".join(f"{x['name']} {x['version']} ({x['hosts_n']})" for x in sc["libs"][:15]))
    return out


def _routing_lines(rt: dict, en: bool) -> list[str]:
    """RPKI/BGP útválasztási helyzet (prefix-szintű összesítés) a riport szöveges soraiban."""
    c = rt.get("counts") or {}
    out = [("RPKI / BGP routing" if en else "RPKI / BGP útválasztás")
           + f" ({rt['ips_checked']} IP, {rt['prefixes_n']} " + ("prefixes" if en else "prefix")
           + f"): valid {c.get('valid', 0)}, invalid {c.get('invalid', 0)}, not-found {c.get('not-found', 0)}, unknown {c.get('unknown', 0)}"
           + (f"; {rt['ips_unknown']} " + ("IPs unresolved (source unavailable)" if en else "IP feloldatlan (a forrás nem válaszolt)") if rt.get("ips_unknown") else "")]
    fs = rt.get("findings") or []
    if fs:
        out.append("⚑ " + "; ".join(f"[{f['severity']}] {f['title_en'] if en else f['title']}: {f['evidence_en'] if en else f['evidence']}" for f in fs[:15]))
    return out


def _mobile_lines(mb: dict, en: bool) -> list[str]:
    """Mobilalkalmazás-leltár (passzív): app-hivatkozások a well-known fájlokból + Apple-adatok + review-jelzések."""
    ios = []
    for a in mb["ios"]:
        s = a.get("store") or {}
        ios.append(a["bundle_id"] + (f" ({s['name']}, {s['seller']}, v{s['version']}, {s['updated'][:10]})" if s else ""))
    out = [("Mobile apps (passive: well-known files + Apple iTunes API)" if en else "Mobilalkalmazások (passzív: well-known fájlok + Apple iTunes API)")
           + f": {len(mb['android'])} Android" + (": " + ", ".join(a["package"] for a in mb["android"][:15]) if mb["android"] else "")
           + f"; {len(mb['ios'])} iOS" + (": " + ", ".join(ios[:15]) if ios else "")]
    if mb.get("findings"):
        out.append(("Mobile app review leads (not proof of anything): " if en else "Mobilalkalmazás review-jelzések (nem bizonyíték): ")
                   + "; ".join(f"[{f['severity']}] {f['title_en'] if en else f['title']} – {f['where']}" for f in mb["findings"][:15]))
    if mb.get("name_matches"):
        out.append(("App Store name matches (unconfirmed): " if en else "App Store névegyezések (nem megerősített): ")
                   + ", ".join(f"{m['name']} / {m['seller']}" for m in mb["name_matches"][:10]))
    return out


def _dnsactive_lines(da: dict, en: bool) -> list[str]:
    """Aktív DNS-ellenőrzések (opt-in): névszerverenként AXFR / DNSSEC-tagadás / rekurzió."""
    out = []
    for d in da.get("domains") or []:
        parts = []
        for n in d["nameservers"]:
            ax, dn, rc = n.get("axfr") or {}, n.get("denial") or {}, n.get("recursion") or {}
            parts.append(f"{n['ns']} ({n['ip']}): AXFR {ax.get('status')}" + (f" ({ax['records']})" if ax.get("status") == "allowed" else "")
                         + f", {dn.get('type')}" + (f" it={dn['iterations']}" if "iterations" in dn else "")
                         + (", " + ("OPEN RECURSION" if en else "NYÍLT REKURZIÓ") if rc.get("open") else ""))
        out.append(("Active DNS checks" if en else "Aktív DNS-ellenőrzések") + f" – {d['domain']}: " + ("; ".join(parts) or "—"))
    for r in da.get("resolvers") or []:
        if (r.get("recursion") or {}).get("open"):
            out.append(("Open resolver on an in-scope host: " if en else "Nyílt resolver hatókörben lévő hoston: ") + f"{r['host']} ({r['ip']})")
    for f in da.get("findings") or []:
        out.append(f"⚑ [{f['severity']}] {f['title_en'] if en else f['title']} – {f['evidence_en'] if en else f['evidence']}")
    if da.get("skipped"):
        out.append(("Skipped (not probed): " if en else "Kihagyva (nem próbáltuk): ") + "; ".join(f"{x['target']}" for x in da["skipped"][:10]))
    out.append(("Probes logged: " if en else "Naplózott próbák: ") + str(da.get("probes", 0)) + " (JSON: dns_active.log)")
    return out


def _udp_lines(up: dict, en: bool) -> list[str]:
    """UDP-próbák (opt-in): IKEv2 poszt-kvantum állapot, DNS, NTP; csak a válaszoló IP-k."""
    out = [("UDP probes" if en else "UDP-próbák") + f" ({up.get('answered', 0)}/{up.get('probed', 0)} " + ("IPs answered" if en else "IP válaszolt") + "): "
           + "; ".join(f"{r['ip']} " + ", ".join(
               [f"IKE/{p} {v.get('pq')}" + (f" {v['dh']}" if v.get("dh") else "") for p, v in (r.get("ike") or {}).items() if v.get("answered")]
               + (["DNS"] if (r.get("dns") or {}).get("answered") else []) + (["NTP"] if (r.get("ntp") or {}).get("answered") else []))
                       for r in (up.get("ips") or [])[:20])]
    for f in up.get("findings") or []:
        if f["severity"] != "info":
            out.append(f"⚑ [{f['severity']}] {f['title_en'] if en else f['title']} – {f['evidence_en'] if en else f['evidence']}")
    out.append(("Probes logged: " if en else "Naplózott próbák: ") + str(up.get("probes", 0)) + " (JSON: udp_probes.log)")
    return out


def _ext_lines(scan: dict, lang: str = "hu") -> list[str]:
    """Bővített felderítés szöveges sorai (MD/HTML/PDF közös forrás)."""
    ext = scan.get("ext") or {}
    en = lang == "en"
    out = []
    c = (ext.get("cloud") or {}).get("result")
    if c:
        out.append(("Cloud storage" if en else "Felhő-tárhelyek") + f" ({len(c['found'])} / {c['tried']}): "
                   + (", ".join(f"{x['provider']}:{x['name']} [{x['state']}]" for x in c["found"][:20]) or "—"))
    g = (ext.get("code") or {}).get("result")
    if g:
        sec = [i for i in g["items"] if i.get("secrets")]
        out.append(("Public code (GitHub)" if en else "Nyilvános kód (GitHub)") + f": {g['total_count']} "
                   + ("hits" if en else "találat") + f"; {len(g['hosts_found'])} " + ("hostnames" if en else "hostnév")
                   + f"; {len(sec)} " + ("files with masked secret patterns" if en else "fájlban maszkolt titok-minta")
                   + (": " + ", ".join(f"{i['repo']}/{i['path']}" for i in sec[:8]) if sec else "")
                   + ("" if not g.get("sources") else " [" + ", ".join(
                       f"{s['provider']}: {s['status']}" for s in g["sources"]) + "]"))
    r = (ext.get("related") or {}).get("result")
    if r:
        out.append(("Related domains" if en else "Kapcsolódó domainek") + f" ({len(r['candidates'])}): "
                   + (", ".join(x["domain"] for x in r["candidates"][:40]) or "—"))
    a = (ext.get("api") or {}).get("result")
    if a:
        out.append(("API inventory" if en else "API-leltár") + f" ({a['hosts_with_api']} " + ("hosts" if en else "host") + f", {a['endpoints_total']} "
                   + ("endpoints" if en else "végpont") + f", {a['write_ops_total']} " + ("write ops" if en else "írási művelet")
                   + f", {a['unauth_write_ops_total']} " + ("without auth" if en else "hitelesítés nélkül") + "): "
                   + "; ".join(f"{r['host']} [{', '.join(r['auth_signals']) or '—'}]" for r in a["hosts"][:15]))
    sc = (ext.get("supply") or {}).get("result")
    if sc:
        out.extend(_supply_lines(sc, en))
    mb = (ext.get("mobile") or {}).get("result")
    if mb:
        out.extend(_mobile_lines(mb, en))
    kt = (ext.get("kemtrail") or {}).get("result")
    if kt:
        out.append("Deep PQ (KEMtrail, external tool)" + f": {kt.get('scanned', 0)} " + ("targets" if en else "cél")
                   + f", {kt.get('hosts_with_result', 0)} " + ("hosts with results" if en else "host eredménnyel"))
    da = (ext.get("dnsactive") or {}).get("result")
    if da:
        out.extend(_dnsactive_lines(da, en))
    up = (ext.get("udp") or {}).get("result")
    if up:
        out.extend(_udp_lines(up, en))
    e = (ext.get("edge") or {}).get("result")
    if e:
        out.append("CDN/WAF" + f" ({e['edge_hosts']}): " + (", ".join(f"{k} {v}" for k, v in e["providers"].items()) or "—")
                   + ("; ⚑ " + ("possible origin servers (review, not proof): " if en else "lehetséges eredeti szerverek (ellenőrizendő, nem bizonyíték): ")
                      + ", ".join(f"{c['candidate']} ← {c['edge_host']} [{'+'.join(c['signals'])}]" for c in e["origin_candidates"][:15])
                      if e["origin_candidates"] else ""))
    rt = (ext.get("routing") or {}).get("result")
    if rt:
        out.extend(_routing_lines(rt, en))
    b = (ext.get("brandefense") or {}).get("result")
    if b:
        live = [h["host"] for h in b["hosts"] if h.get("state") != "no-dns"]
        nores = len(b["hosts"]) - len(live)
        out.append(("Brandefense assets" if en else "Brandefense-eszközök") + f" ({len(live)}, +{b.get('added', 0)} "
                   + ("added to the inventory" if en else "a leltárhoz adva")
                   + (f"; {nores} " + ("do not resolve" if en else "nem old fel") if nores else "") + "): "
                   + (", ".join(live[:60]) or "—"))
        inc = b.get("incidents") or {}
        if inc.get("total"):
            cnt = lambda d: ", ".join(f"{k} {v}" for k, v in (d or {}).items()) or "—"  # noqa: E731
            out.append(("Brandefense incidents (counts only)" if en else "Brandefense-incidensek (csak darabszám)")
                       + f": {inc['total']}" + (" (partial)" if en and inc.get("partial") else " (részleges)" if inc.get("partial") else "")
                       + f"; {'by module' if en else 'modul'}: {cnt(inc.get('by_module'))}"
                       + f"; {'by severity' if en else 'súlyosság'}: {cnt(inc.get('by_severity'))}"
                       + f"; {'by type' if en else 'típus'}: {cnt(inc.get('by_type'))}")
    return out


def _lk_rows(scan: dict) -> list[dict]:
    lk = scan.get("lookalike") or {}
    return lk.get("registered") or []

def _seo_view(seo: dict | None, lang: str = "hu") -> dict | None:
    """Nyelvfüggetlen nézet a riportokhoz: webhelyenként pontszám, kategóriák, találatok (HU/EN)."""
    if not seo or not (seo.get("sites") or seo.get("quick")):
        return None
    T = _SEO_T.get(lang, _SEO_T["hu"])
    sites = []
    for st in seo.get("sites") or []:
        sc = st.get("score") or {}
        sites.append({
            "url": st.get("final_url") or st.get("url"), "error": st.get("error"),
            "overall": sc.get("overall"), "words": (st.get("facts") or {}).get("words_nojs"),
            "cats": ", ".join(f"{T['cats'].get(k, k)} {v}" for k, v in (sc.get("by_cat") or {}).items()),
            "findings": [(f.get("severity", ""), _fl(f, lang, "title"), _fl(f, lang, "evidence")) for f in st.get("findings") or []],
        })
    quick = []
    for q in seo.get("quick") or []:
        fa = q.get("facts") or {}
        quick.append({"url": q.get("final_url") or q.get("url"), "status": fa.get("status") or fa.get("error"),
                      "title": fa.get("title"), "words": fa.get("words_nojs"),
                      "issues": [_fl(f, lang, "title") for f in q.get("findings") or []]})
    return {"T": T, "sites": sites, "quick": quick}


def _seo_md(seo, lang="hu") -> list[str]:
    v = _seo_view(seo, lang)
    if not v:
        return []
    T, L = v["T"], ["", f"## {v['T']['h']}", ""]
    for s in v["sites"]:
        L.append(f"### {s['url']}" + (f" — {T['score']}: {s['overall']}/100" if s["overall"] is not None else ""))
        if s["error"]:
            L.append(f"- ⚠ {s['error']}")
        if s["cats"]:
            L.append(f"- {s['cats']}" + (f" · {s['words']} {T['words']}" if s["words"] is not None else ""))
        for sev, title, ev in s["findings"] or [("", T["none"], "")]:
            L.append(f"- **{sev}** {title}" + (f" — {ev}" if ev else ""))
        L.append("")
    if v["quick"]:
        L.append(f"### {T['quick']}")
        for q in v["quick"]:
            L.append(f"- {q['url']} — HTTP {q['status']} · {q['title'] or '–'} · {q['words']} {T['words']}"
                     + (f" — {'; '.join(q['issues'])}" if q["issues"] else ""))
        L.append("")
    L.append(f"_{T['nm']}_")
    return L


def _seo_html(seo, lang="hu") -> str:
    v = _seo_view(seo, lang)
    if not v:
        return ""
    T = v["T"]
    out = [f'<h2>{E(T["h"])}</h2>']
    for s in v["sites"]:
        out.append(f'<h3>{E(s["url"])}' + (f' — {E(T["score"])}: {s["overall"]}/100' if s["overall"] is not None else "") + "</h3>")
        if s["error"]:
            out.append(f'<p class="warn">{E(s["error"])}</p>')
        if s["cats"]:
            out.append(f'<p class="meta">{E(s["cats"])}' + (f' · {s["words"]} {E(T["words"])}' if s["words"] is not None else "") + "</p>")
        li = "".join(f'<li><b>{E(sev)}</b> {E(title)}' + (f' — {E(ev)}' if ev else "") + "</li>" for sev, title, ev in s["findings"])
        out.append(f'<ul class="find">{li or "<li>" + E(T["none"]) + "</li>"}</ul>')
    if v["quick"]:
        li = "".join(f'<li>{E(q["url"])} — HTTP {E(str(q["status"]))} · {E(q["title"] or "–")} · {E(str(q["words"]))} {E(T["words"])}'
                     + (f' — {E("; ".join(q["issues"]))}' if q["issues"] else "") + "</li>" for q in v["quick"])
        out.append(f'<h3>{E(T["quick"])}</h3><ul class="find">{li}</ul>')
    out.append(f'<p class="meta">{E(T["nm"])}</p>')
    return "".join(out)


# ---------------- Markdown-jelentés ----------------
def _net_line(i: dict) -> str:
    parts = [i.get("ip", "")]
    if i.get("ptr"):
        parts.append(f"PTR {i['ptr']}")
    if i.get("asn"):
        parts.append(f"AS{i['asn']}" + (f" {i['org']}" if i.get("org") else "") + (f" ({i['cc']})" if i.get("cc") else ""))
    return " · ".join(p for p in parts if p)


def _pq_ports(pq: dict | None) -> list[dict]:
    """A hoston mért TLS-portok PQ-eredményei: az első (443 előnyben) + az `others` lista."""
    pq = pq or {}
    return [x for x in [pq, *(pq.get("others") or [])] if x and x.get("kex")]


def _pq_lines(h: dict, t: dict) -> list[str]:
    """Portonként egy nyers (nem escape-elt) sor: verdikt · kulcscsere · TLS · cert · aláírás · gyenge cert."""
    xs = _pq_ports(h.get("pq"))
    vmap = {"hybrid": t["pq_hybrid"], "classical": t["pq_classical"], "unknown": t["pq_unknown"],
            "pq_supported": t["pq_supported"], "classical_negotiated": t["pq_classical_neg"]}
    out = []
    for x in xs:
        k, c = x.get("kex") or {}, x.get("cert") or {}
        det = []
        if x.get("proto") == "ssh":
            det.append("SSH")
        elif x.get("starttls"):
            det.append("STARTTLS " + x["starttls"].upper())
        if k.get("group"):
            det.append(f'{t["pq_kex"]} {k["group"]}')
        if x.get("browser") in ("pq", "classical") and x.get("verdict") not in ("hybrid",):
            det.append(t["pq_browser"] + " " + x["browser"])
        if k.get("tls"):
            det.append(f'TLS {k["tls"]}')
        if c.get("key_alg"):
            det.append(f'{t["pq_cert"]} {c["key_alg"]}' + (f' {c["key_bits"]}' if c.get("key_bits") else ""))
        if c.get("sig_alg"):
            det.append(f'{t["pq_sig"]} {c["sig_alg"]}')
        if x.get("auth") == "weak":
            det.append(t["pq_weak"])
        pre = f'{x["port"]}: ' if len(xs) > 1 and x.get("port") else ""
        out.append(pre + vmap.get(x.get("verdict"), "?") + (" · " + " · ".join(det) if det else ""))
    return out


# ---- TLS-posture (6b): portonként egy nyers sor ----
def _tls_lines(h: dict, lang: str = "hu") -> list[str]:
    """Portonként: max verzió · elavult protokollok · gyenge cipher · FS · lánc · lejárat · HSTS · OCSP · újrahasznosítás."""
    try:
        from .tlsposture import tls_ports
    except Exception:  # noqa: BLE001
        return []
    en = lang == "en"
    xs = tls_ports(h)
    out = []
    for x in xs:
        det = []
        if x.get("max_version"):
            det.append(("max " if en else "legfeljebb ") + x["max_version"])
        old = [k for k, v in (x.get("protocols") or {}).items() if v]
        if old:
            det.append(("accepts " if en else "elfogad: ") + ", ".join(old))
        cs = x.get("cipher") or {}
        if cs.get("weak"):
            det.append(("weak ciphers: " if en else "gyenge cipher: ") + ", ".join(w["cipher"] for w in cs["weak"]))
        if cs.get("forward_secrecy") is False:
            det.append("no FS" if en else "nincs FS")
        elif cs.get("forward_secrecy"):
            det.append("FS")
        ch, c = x.get("chain") or {}, x.get("cert") or {}
        if c:
            if c.get("self_signed"):
                det.append("self-signed" if en else "önaláírt")
            elif ch.get("ok") is False:
                det.append(("chain: " if en else "lánc: ") + str(ch.get("error") or "invalid"))
            elif ch.get("ok"):
                det.append("chain OK" if en else "lánc rendben")
            if c.get("hostname_ok") is False:
                det.append("hostname mismatch" if en else "hostnév nem egyezik")
            if c.get("days_left") is not None:
                d = c["days_left"]
                det.append((f"expired {-d} d ago" if en else f"{-d} napja lejárt") if d < 0
                           else (f"expires in {d} d" if en else f"{d} nap múlva jár le"))
        hs = x.get("hsts")
        if hs is not None:
            if hs.get("present"):
                det.append(f'HSTS {hs.get("max_age")}' + ("+sub" if hs.get("include_subdomains") else "")
                           + ("+preload" if hs.get("preload") else ""))
            else:
                det.append("no HSTS" if en else "nincs HSTS")
        if x.get("ocsp_stapled") is not None:
            det.append(("OCSP stapled" if x["ocsp_stapled"] else "no OCSP stapling") if en
                       else ("OCSP stapled" if x["ocsp_stapled"] else "nincs OCSP-stapling"))
        if x.get("reuse"):
            det.append((f'cert shared by {x["reuse"]["hosts"]} hosts' if en
                        else f'a tanúsítvány {x["reuse"]["hosts"]} hoston szerepel'))
        pre = f'{x["port"]}: ' if len(xs) > 1 and x.get("port") else ""
        out.append(pre + (" · ".join(det) if det else "—"))
    return out


def _tls_cell(h: dict, port) -> str:
    """XLSX-cella egy port TLS-posture-jéhez (rövid, angol)."""
    try:
        from .tlsposture import tls_ports
    except Exception:  # noqa: BLE001
        return ""
    for x in tls_ports(h):
        if x.get("port") == port:
            ids = [f["id"][4:] for f in x.get("findings") or [] if f.get("severity") != "info"]
            return (x.get("max_version") or "") + (" · " + ", ".join(ids) if ids else " · ok")
    return ""


def _pq_advice(h: dict, lang: str) -> list[str]:
    """Egyedi javítási útmutató-szövegek a host PQ-leleteihez (portonként nem ismétel)."""
    try:
        from .pqscan import ADVICE
    except Exception:  # noqa: BLE001
        return []
    seen, out = set(), []
    for x in _pq_ports(h.get("pq")):
        for code in x.get("advice") or []:
            if code in ADVICE and code not in seen:
                seen.add(code)
                out.append(ADVICE[code][0 if lang == "hu" else 1])
    return out


def _pq_summary(hosts: list[dict]) -> dict:
    s = {"ports": 0, "hybrid": 0, "classical": 0, "weak_cert": 0, "pq_supported": 0, "undecided": 0}
    for h in hosts:
        for x in _pq_ports(h.get("pq")):
            s["ports"] += 1
            s["hybrid"] += x.get("verdict") == "hybrid"
            s["classical"] += x.get("verdict") in ("classical", "classical_negotiated")
            s["pq_supported"] += x.get("verdict") == "pq_supported"
            s["undecided"] += x.get("verdict") == "unknown"
            s["weak_cert"] += x.get("auth") == "weak"
    return s


def _pq_summary_txt(hosts: list[dict], lang: str = "hu") -> str:
    s = _pq_summary(hosts)
    if not s["ports"]:
        return ""
    if lang == "en":
        txt = f'{s["hybrid"]}/{s["ports"]} ports (TLS/STARTTLS/SSH) offer post-quantum (hybrid) key exchange'
        if s["pq_supported"]:
            txt += f' · {s["pq_supported"]} support it but do not select it for browsers'
        if s["undecided"]:
            txt += f' · {s["undecided"]} inconclusive'
        if s["weak_cert"]:
            txt += f' · {s["weak_cert"]} weak certificate(s) (RSA <2048 bit / SHA-1)'
    else:
        txt = f'{s["hybrid"]}/{s["ports"]} port (TLS/STARTTLS/SSH) kínál poszt-kvantum (hibrid) kulcscserét'
        if s["pq_supported"]:
            txt += f' · {s["pq_supported"]} támogatja, de böngészőnek nem ezt választja'
        if s["undecided"]:
            txt += f' · {s["undecided"]} nem eldönthető'
        if s["weak_cert"]:
            txt += f' · {s["weak_cert"]} gyenge tanúsítvány (RSA <2048 bit / SHA-1)'
    return txt


_AREA_LBL = {"spf": "SPF", "dmarc": "DMARC", "dkim": "DKIM", "mta_sts": "MTA-STS", "tls_rpt": "TLS-RPT", "dnssec": "DNSSEC"}
_LVL_MARK = {"ok": "✓", "warn": "⚠", "bad": "✗", "info": "ℹ"}


def _mail_lines(p: dict, lang: str = "hu") -> list[tuple[str, str, str]]:
    """(terület, szint, szöveg) – az e-mail/DNS posture tartalmi értékelése; régi scanre a tárolt szövegekből."""
    from . import mailposture
    out = []
    for area, v in mailposture.view(p).items():
        for i in v["items"]:
            out.append((_AREA_LBL[area], i["level"], i["en"] if lang == "en" else i["hu"]))
    return out


_META_LBL = {"sectxt": "security.txt", "registration": "RDAP", "caa": "CAA", "dane": "DANE/TLSA", "saas": "SaaS"}


def _meta_lines(p: dict, lang: str = "hu") -> list[tuple[str, str, str]]:
    """(terület, szint, szöveg) – security.txt, regisztráció, CAA/DANE, SaaS-jelek (`posture["meta"]`; régi scanre üres)."""
    from . import domainmeta
    return [(_META_LBL[a], i["level"], i["en"] if lang == "en" else i["hu"])
            for a, v in domainmeta.view(p).items() for i in v["items"]]


def _tk_txt(t: dict, lang: str = "hu") -> str:
    """A takeover-állapot szövege (status mezővel az új, ahol nincs, a régi confirmed/suspected)."""
    st = t.get("status")
    if not st:
        return ("confirmed" if lang == "en" else "megerősítve") if t.get("confirmed") else ("suspected" if lang == "en" else "gyanús")
    hu = {"likely_claimable": "valószínűleg lefoglalható", "provider_error_page": "szolgáltatói hibaoldal",
          "dangling": "lógó CNAME", "not_claimable": "nem lefoglalható", "inconclusive": "nem eldönthető"}
    return st.replace("_", " ") if lang == "en" else hu.get(st, st)


def _deleg_txt(p: dict, lang: str = "hu") -> str:
    """NS/MX-takeover jelzések (csak ha vannak): `kind:cél (állapot)`."""
    items = [f"{d['kind'].upper()} {d['target']} ({_tk_txt(d, lang)})" for d in (p.get("delegation") or [])]
    return "; ".join(items)


def _dnssec_txt(p: dict, lang: str = "hu") -> str:
    """„✓ van — KSK ECDSAP256SHA256, ZSK RSASHA256 1024 ⚠ gyenge” – a DNSSEC-algoritmusokkal."""
    en = lang == "en"
    base = ("✓ present" if en else "✓ van") if p.get("dnssec") else ("✗ missing" if en else "✗ hiányzik")
    keys, algs = p.get("dnssec_keys") or [], p.get("dnssec_algs") or []
    warn = {"deprecated": "⚠ deprecated" if en else "⚠ elavult", "weak": "⚠ weak" if en else "⚠ gyenge"}
    if keys:
        items = [f'{k["role"]} {k["name"]}' + (f' {k["bits"]}' if k.get("bits") else "")
                 + (f' {warn[k["status"]]}' if k.get("status") in warn else "") for k in keys]
    else:
        items = [a["name"] + (f' {warn[a["status"]]}' if a.get("status") in warn else "") for a in algs]
    return base + (" — " + ", ".join(items) if items else "")


def _host_md(h: dict) -> str:
    st = _status(h)
    badge = {"takeover": "🔴 TAKEOVER", "exposed": "🟠 KITETT", "live": "🟢 élő", "dead": "⚪ nem él"}[st]
    lines = [f"### {h['host']}  —  {badge}", ""]
    # DNS
    dns = []
    if h.get("ips"):
        dns.append(f"**IP:** {', '.join(h['ips'])}")
    if h.get("cname"):
        dns.append(f"**CNAME:** {h['cname']}")
    dns.append("**Forrás:** " + ("brute" if h.get("source_brute") else "passzív") + (" · wildcard" if h.get("wildcard") else ""))
    lines.append(" · ".join(dns))
    # hálózat/ASN
    info = h.get("ips_info") or []
    if any(i.get("asn") or i.get("ptr") for i in info):
        lines.append("")
        lines.append("**Hálózat:**")
        for i in info:
            line = _net_line(i)
            if line:
                lines.append(f"- {line}")
    # technológia
    if h.get("tech"):
        lines.append("")
        lines.append("**Technológia:** " + ", ".join(h["tech"]))
    # kvantum-reziliencia (portonként)
    pql = _pq_lines(h, _RT["hu"])
    if pql:
        lines.append("")
        if len(pql) == 1:
            lines.append(f"**Kvantum-reziliencia (TLS):** {pql[0]}")
        else:
            lines.append("**Kvantum-reziliencia (TLS):**")
            lines += [f"- {x}" for x in pql]
        _adv = _pq_advice(h, "hu")
        if _adv:
            lines.append("**Javítás:** " + " ".join(_adv) + " (KEMtrail FINDINGS: https://github.com/Nextron-Labs/KEMtrail/blob/main/docs/FINDINGS.md)")
    # TLS-posture (6b)
    tll = _tls_lines(h, "hu")
    if tll:
        lines.append("")
        if len(tll) == 1:
            lines.append(f"**TLS-posture:** {tll[0]}")
        else:
            lines.append("**TLS-posture:**")
            lines += [f"- {x}" for x in tll]
    # takeover
    if h.get("takeover") and h["takeover"].get("service"):
        t = h["takeover"]
        lines.append("")
        lines.append(f"**Lehetséges takeover:** {t['service']} → {t.get('cname','')} "
                     f"({_tk_txt(t)})" + (f" — {t['evidence']}" if t.get("evidence") else ""))
    # tartalom-változás (best-effort jelzés, nem biztonsági lelet)
    if h.get("content_diff"):
        cd = h["content_diff"]
        lines.append("")
        lines.append(f"**Tartalomváltozás:** {cd['title']} — {cd['evidence']}")
    # kitettség
    if h.get("exposed_flags"):
        lines.append("")
        lines.append("**Kitett szolgáltatás:** " + ", ".join(h["exposed_flags"]))
    # sebezhetőség
    if h.get("vuln"):
        lines.append("")
        lines.append("**Sebezhetőség / kitettség:**")
        for v in h["vuln"]:
            ev = f" — {v['evidence']}" if v.get("evidence") else ""
            lines.append(f"- [{v.get('severity','?')}] {v.get('title','')}{ev}")
    # ismert CVE – külön verzió- és ujjlenyomat-alapú csoport
    def _md_cve(items, title):
        if not items:
            return
        lines.append("")
        lines.append(f"**{title}:**")
        for v in items:
            cve = _cvetxt(v)
            ev = f" — {v['evidence']}" if v.get("evidence") else ""
            lines.append(f"- [{v.get('severity','?')}] {v.get('title','')}{cve}{ev}")
    cves = h.get("cve") or []
    _md_cve([v for v in cves if (v.get("method") or "version") in ("version", "version-distro")], "Ismert CVE — verzió alapján")
    _md_cve([v for v in cves if v.get("method") == "fingerprint"], "Ismert CVE — ujjlenyomat alapján")
    # kitett AI / low-code / monitoring eszközök
    if h.get("svc"):
        lines.append("")
        lines.append("**Kitett eszközök (AI / low-code / monitoring):**")
        for v in h["svc"]:
            cve = _cvetxt(v)
            ev = f" — {v['evidence']}" if v.get("evidence") else ""
            ver = f" {v['version']}" if v.get("version") else ""
            lines.append(f"- [{v.get('severity','?')}] {v.get('product','')}{ver} — {v.get('title','')}{cve}{ev}")
    if h.get("disco"):
        lines.append("")
        lines.append("**Content discovery:**")
        for v in h["disco"]:
            ev = f" — {v['evidence']}" if v.get("evidence") else ""
            lines.append(f"- [{v.get('severity','?')}] {v.get('title','')}{ev}")
    sp = h.get("supply") or {}
    if sp.get("status") == "ok" and (sp.get("findings") or sp.get("third_parties")):
        lines.append("")
        lines.append("**Ellátási lánc:**")
        for v in sp.get("findings") or []:
            lines.append(f"- [{v.get('severity','?')}] {v.get('title','')} — {v.get('evidence','')}")
        for v in (sp.get("cve") or [])[:5]:
            lines.append(f"- [{v.get('severity','?')}] {v.get('title','')}")
        if sp.get("third_parties"):
            lines.append("- Harmadik felek: " + ", ".join(f"{t['name'] or t['reg']}" for t in sp["third_parties"][:12]))
    # portok
    if h.get("ports"):
        lines.append("")
        lines.append("**Nyitott portok:**")
        lines.append("")
        lines.append("| Port | Szolgáltatás | Részlet | RTT |")
        lines.append("|---|---|---|---|")
        for p in h["ports"]:
            http = p.get("http") or {}
            tls = p.get("tls") or {}
            det = []
            if http.get("status"):
                det.append(f"HTTP {http['status']}")
            if http.get("server"):
                det.append(http["server"])
            if http.get("powered_by"):
                det.append(http["powered_by"])
            if http.get("title"):
                det.append(f"„{http['title']}”")
            if p.get("tech"):
                det.append(", ".join(p["tech"]))
            if tls.get("cn"):
                det.append(f"CN={tls['cn']}")
            if p.get("banner"):
                det.append(p["banner"])
            seen, ded = set(), []
            for d in det:
                d = str(d)
                if d.lower() not in seen:
                    seen.add(d.lower())
                    ded.append(d)
            detail = "; ".join(ded).replace("|", "\\|") or "—"
            rtt = f"{p['rtt_ms']} ms" if p.get("rtt_ms") is not None else "—"
            lines.append(f"| {p['port']} | {p.get('name','?')} | {detail} | {rtt} |")
    if h.get("tls_sans"):
        lines.append("")
        lines.append("**TLS SAN (új nevek):** " + ", ".join(h["tls_sans"]))
    lines.append("")
    return "\n".join(lines)


def build_markdown(scan: dict, hosts: list[dict]) -> str:
    domain = scan.get("domain", "")
    p = scan.get("posture") or {}
    wc = scan.get("wildcard") or []
    n_live = sum(1 for h in hosts if h.get("alive"))
    n_exp = sum(1 for h in hosts if _status(h) == "exposed")
    n_tk = sum(1 for h in hosts if _status(h) == "takeover")
    n_ports = sum(len(h.get("ports", [])) for h in hosts)

    L = [f"# domain-recon — {domain}", ""]
    ver = f" · v{scan['version']}" + (f" ({scan['build']})" if scan.get("build") else "") if scan.get("version") else ""
    L.append(f"*Vizsgálat: {_fmt_dt(scan.get('created'))}{ver} · "
             f"passzív: {scan.get('status','?')} · aktív: {scan.get('active_status','none')}*")
    L.append("")
    L.append(f"**Összegzés:** {len(hosts)} host · {n_live} élő · {n_tk} takeover · {n_exp} kitett · {n_ports} nyitott port")
    L.append("")
    if _pq_summary_txt(hosts):
        L.append(f"**Kvantum-reziliencia:** {_pq_summary_txt(hosts)}")
        L.append("")
    L += _ai_md(scan.get("ai"), hosts)
    L += _grouped_md(_grouped(hosts, "hu"))
    # posture
    L.append("## DNS / e-mail posture (apex)")
    def ok(v): return "✓ van" if v else "✗ hiányzik"
    L.append("")
    L.append(f"- **SPF:** {ok(p.get('spf_ok'))}" + (f" — `{p['spf']}`" if p.get("spf") else ""))
    L.append(f"- **DMARC:** {ok(p.get('dmarc_ok'))}" + (f" — `{p['dmarc']}`" if p.get("dmarc") else ""))
    L.append(f"- **DKIM:** " + (", ".join(p["dkim"]) if p.get("dkim") else "✗ nincs ismert selector"))
    L.append(f"- **CAA:** " + (", ".join(p["caa"]) if p.get("caa") else "✗ nincs"))
    L.append(f"- **MX:** " + (", ".join(p["mx"]) if p.get("mx") else "✗ nincs"))
    L.append(f"- **NS:** " + (", ".join(p["ns"]) if p.get("ns") else "—"))
    L.append(f"- **MTA-STS:** {ok(p.get('mta_sts'))} · **TLS-RPT:** {ok(p.get('tls_rpt'))} · **BIMI:** {ok(p.get('bimi'))}")
    L.append(f"- **DNSSEC:** {_dnssec_txt(p, 'hu')}")
    if p.get("delegation"):
        L.append(f"- **NS/MX takeover-gyanú:** {_deleg_txt(p)}")
    ml = _mail_lines(p, "hu")
    if ml:
        L.append("")
        L.append("### E-mail és DNS: tartalmi értékelés")
        L += [f"- {_LVL_MARK[lv]} **{a}:** {tx}" for a, lv, tx in ml]
    mt = _meta_lines(p, "hu")
    if mt:
        L.append("")
        L.append("### Domain-regisztráció, security.txt, CAA/DANE, SaaS-jelek")
        L += [f"- {_LVL_MARK[lv]} **{a}:** {tx}" for a, lv, tx in mt]
    ext_l = _ext_lines(scan, "hu")
    if ext_l:
        L.append("")
        L.append("## Bővített felderítés")
        L += [f"- {x}" for x in ext_l]
    lk = _lk_rows(scan)
    if lk:
        L.append("")
        L.append(f"## Megtévesztő domainek (regisztrált, {len(lk)} db; csak DNS)")
        for x in lk[:60]:
            L.append(f"- `{x['domain']}` ({x['kind']})" + (" · MX" if x.get("mx") else "") + (f" · {', '.join(x['a'])}" if x.get("a") else ""))
    if wc:
        L.append(f"- **Wildcard DNS:** ⚠ aktív — {', '.join(wc)}")
    L.append("")

    # hostok három csoportban: figyelmet igénylő / élő / nem élő
    order = {"takeover": 0, "exposed": 1, "live": 2, "dead": 3}
    attn = sorted([h for h in hosts if _status(h) in ("takeover", "exposed")],
                  key=lambda h: (order[_status(h)], h["host"]))
    live = sorted([h for h in hosts if _status(h) == "live"], key=lambda h: h["host"])
    dead = sorted([h for h in hosts if _status(h) == "dead"], key=lambda h: h["host"])

    L += _seo_md(scan.get("seo"), "hu")
    if attn:
        L.append("## ⚠ Figyelmet igénylő hostok")
        L.append("")
        for h in attn:
            L.append(_host_md(h))
            L.append("---")
            L.append("")
    if live:
        L.append("## Élő hostok")
        L.append("")
        for h in live:
            L.append(_host_md(h))
            L.append("---")
            L.append("")
    if dead:
        L.append("## Nem élő / fel nem oldott hostok")
        L.append("")
        for h in dead:
            cn = f" (CNAME {h['cname']})" if h.get("cname") else ""
            L.append(f"- {h['host']}{cn}")
        L.append("")
    L.append("---")
    L.append("*sadrobot · domain-recon · csak engedélyezett célpontra*")
    return "\n".join(L)


# ---------------- XLSX (formázott, hosztonként csoportosítva; sadrobot paletta, nem Yettel) ----------------
# Semleges paletta: sötét kékeszöld fejléc, cián akcentcsík, halvány host-sávozás.
_DARK, _ACCENT, _PALE = "0E2733", "0B8FA0", "E7F2F6"
_X_HEADERS = ["Host", "Alive", "IP Address(es)", "CNAME", "Port", "Service",
              "HTTP Status", "Server", "Page Title", "TLS CN", "Banner", "PQ (TLS)", "TLS posture"]
_X_WIDTHS = [39, 8, 49, 39, 8, 14, 13, 34, 34, 32, 37, 30, 34]
_X_LAST = chr(64 + len(_X_HEADERS))          # utolsó oszlop betűje (L)
_X_CENTER = {2, 5, 7}
_X_NUM = {5, 7}
_X_STATUS = [(200, 299, "D6EEDD", "1F8A4C"), (300, 399, "DCEBF3", "1F5E80"),
             (400, 499, "FBE6CF", "9A6A12"), (500, 599, "F6D9D5", "B02A1E")]


def _pq_cell(x: dict | None) -> str:
    """XLSX-cella egy port PQ-eredményéhez: „hybrid X25519MLKEM768” / „classical x25519 · weak cert”."""
    if not x:
        return ""
    v = (x.get("verdict") or "unknown") + (f' {x["kex"]["group"]}' if (x.get("kex") or {}).get("group") else "")
    return v + (" · weak cert" if x.get("auth") == "weak" else "")


def _x_rows(hosts: list[dict]) -> list[list]:
    """Egy sor portonként; a host-mezők MINDEN során kitöltve (a hostonkénti sávozás így működik)."""
    order = {"takeover": 0, "exposed": 1, "live": 2, "dead": 3}
    out = []
    for h in sorted(hosts, key=lambda x: (order[_status(x)], x["host"])):
        alive = "yes" if h.get("alive") else "no"
        ips = " ".join(h.get("ips", []))
        cname = h.get("cname") or ""
        ports = h.get("ports") or []
        if not ports:
            out.append([h["host"], alive, ips, cname, "", "", "", "", "", "", "", "", ""])
            continue
        pqp = {x.get("port"): x for x in _pq_ports(h.get("pq"))}
        for p in ports:
            http = p.get("http") or {}
            tls = p.get("tls") or {}
            out.append([h["host"], alive, ips, cname, p["port"], p.get("name", ""),
                        http.get("status", ""), http.get("server", ""), http.get("title", ""),
                        tls.get("cn", ""), (p.get("banner") or "")[:200], _pq_cell(pqp.get(p["port"])),
                        _tls_cell(h, p["port"])])
    return out


def build_xlsx(scan: dict, hosts: list[dict], classification: str = "Confidential") -> bytes:
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.styles.differential import DifferentialStyle
    from openpyxl.formatting.rule import Rule, FormulaRule, CellIsRule
    from openpyxl.comments import Comment

    def fill(c):
        return PatternFill(start_color=c, end_color=c, fill_type="solid")

    domain = scan.get("domain", "")
    scan_id = scan.get("id", "")
    ts = _fmt_dt(scan.get("created"))
    data = _x_rows(hosts)
    first, last = 5, max(5, 4 + len(data))

    wb = Workbook()
    ws = wb.active
    ws.title = f"recon_{domain}_{scan_id}"[:31]
    ws.sheet_view.showGridLines = False
    ws.sheet_properties.tabColor = _DARK

    ws["A1"] = f"Domain Recon — {domain}"
    ws["A1"].font = Font(name="Calibri", size=18, bold=True, color=_DARK)
    ws[f"{_X_LAST}1"] = classification
    ws[f"{_X_LAST}1"].font = Font(name="Calibri", size=10, color="000000")
    ws[f"{_X_LAST}1"].alignment = Alignment(horizontal="right")
    ws["A2"] = ('="External attack-surface scan   ·   "&COUNTA($A$5:$A$%d)&'
                '"   records   ·   Scan %s   ·   ID %s"') % (last, ts, scan_id)
    ws["A2"].font = Font(name="Calibri", size=10, color=_DARK)
    ws["A2"].comment = Comment(f"domain-recon scan · domain {domain} · id {scan_id} · {ts} · "
                               f"v{scan.get('version','')} {scan.get('build','')}".strip(), "recon")
    for c in range(1, len(_X_HEADERS) + 1):
        ws.cell(3, c).fill = fill(_ACCENT)
    ws.row_dimensions[3].height = 6

    for c, h in enumerate(_X_HEADERS, 1):
        cell = ws.cell(4, c, h)
        cell.fill = fill(_DARK)
        cell.font = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
        cell.alignment = Alignment(vertical="center")
    ws.row_dimensions[4].height = 22

    for r, row in enumerate(data, first):
        for c in range(1, len(_X_HEADERS) + 1):
            v = row[c - 1] if c - 1 < len(row) else ""
            v = None if v == "" else v
            if v is not None and c in _X_NUM:
                try:
                    v = int(v)
                except (ValueError, TypeError):
                    pass
            cell = ws.cell(r, c, v)
            cell.font = Font(name="Calibri", size=11)
            cell.alignment = Alignment(vertical="center",
                                       horizontal="center" if c in _X_CENTER else None)

    for i, w in enumerate(_X_WIDTHS):
        ws.column_dimensions[chr(65 + i)].width = w
    ws.freeze_panes = "A5"
    ws.auto_filter.ref = f"A4:{_X_LAST}{last}"

    body, gcol = f"A{first}:{_X_LAST}{last}", f"G{first}:G{last}"
    prio = 1
    for lo, hi, bg, fc in _X_STATUS:
        rule = CellIsRule(operator="between", formula=[str(lo), str(hi)], fill=fill(bg), font=Font(color=fc))
        rule.priority = prio
        prio += 1
        ws.conditional_formatting.add(gcol, rule)
    divider = Rule(type="expression", formula=["$A5<>$A4"],
                   dxf=DifferentialStyle(border=Border(top=Side(style="thin", color=_DARK))))
    divider.priority = prio
    prio += 1
    ws.conditional_formatting.add(body, divider)
    band = FormulaRule(formula=["ISODD(SUMPRODUCT(--($A$5:$A5<>$A$4:$A4)))"], fill=fill(_PALE))
    band.priority = prio
    ws.conditional_formatting.add(body, band)

    ws.oddHeader.right.text = classification
    ws.oddFooter.right.text = "&P"

    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


# ---------------- Nyomtatható HTML-jelentés (böngészőből PDF) ----------------
_RT = {
 "hu": {"doc":"domain-recon jelentés","title":"Feltérképezési jelentés —","back":"← Vissza",
   "print":"Nyomtatás","pdf":"PDF letöltés","md":"Markdown","content":"Tartalom",
   "passive":"passzív","active":"aktív","cve":"CVE",
   "st_host":"Host","st_live":"Élő","st_tk":"Takeover","st_exp":"Kitett","st_ports":"Nyitott port","st_cve":"CVE-találat",
   "posture":"DNS / e-mail posture","present":"✓ van","missing":"✗ hiányzik","none":"✗ nincs","wildcard":"Wildcard DNS",
   "attn":"⚠ Figyelmet igénylő hostok","live":"Élő hostok","dead":"Nem élő / fel nem oldott",
   "b_tk":"TAKEOVER","b_exp":"KITETT","b_live":"élő","b_dead":"nem él",
   "ip":"IP","cname":"CNAME","source":"Forrás","brute":"brute","psv":"passzív","tech":"Technológia",
   "takeover":"Lehetséges takeover","confirmed":"megerősítve","suspected":"gyanús","content_diff":"Tartalomváltozás",
   "cve_ver":"Ismert CVE — verzió alapján","cve_fp":"Ismert CVE — ujjlenyomat alapján","vuln":"Kitettség / sebezhetőség",
   "exposed_svc":"Kitett szolgáltatás","svc_tools":"Kitett eszközök (AI / low-code / monitoring)","disco_sec":"Content discovery (útfelderítés)","supply_sec":"Ellátási lánc (külső erőforrások)","pq":"Kvantum-reziliencia (TLS)",
   "pq_hybrid":"kvantum-biztos (hibrid ML-KEM)","pq_classical":"klasszikus — HNDL-kockázat","pq_unknown":"nem eldönthető",
   "pq_supported":"támogatja, de nem ezt választja","pq_classical_neg":"klasszikus egyeztetve (PQ-támogatás nem eldönthető)","pq_browser":"böngésző kapja:","pq_fix":"Javítás",
   "pq_kex":"kulcscsere","pq_cert":"cert","pq_sig":"aláírás","pq_weak":"⚠ gyenge tanúsítvány (RSA <2048 / SHA-1)","pq_sum":"Kvantum-reziliencia",
   "th_port":"Port","th_svc":"Szolgáltatás","th_detail":"Részlet","th_rtt":"RTT","tls_san":"TLS SAN",
   "p_silent":"nem válaszol – nem megerősített",
   "footer":"sadrobot · domain-recon · csak engedélyezett célpontra",
   "pr_full":"Teljes","pr_ai":"Csak AI-elemzés","pr_cve":"Csak CVE","pr_php":"PHP CVE","pr_apache":"Apache CVE","pr_conf":"Confluence CVE"},
 "en": {"doc":"domain-recon report","title":"Reconnaissance report —","back":"← Back",
   "print":"Print","pdf":"Download PDF","md":"Markdown","content":"Content",
   "passive":"passive","active":"active","cve":"CVE",
   "st_host":"Hosts","st_live":"Live","st_tk":"Takeover","st_exp":"Exposed","st_ports":"Open ports","st_cve":"CVE hits",
   "posture":"DNS / email posture","present":"✓ present","missing":"✗ missing","none":"✗ none","wildcard":"Wildcard DNS",
   "attn":"⚠ Hosts needing attention","live":"Live hosts","dead":"Dead / unresolved",
   "b_tk":"TAKEOVER","b_exp":"EXPOSED","b_live":"live","b_dead":"dead",
   "ip":"IP","cname":"CNAME","source":"Source","brute":"brute","psv":"passive","tech":"Technology",
   "takeover":"Possible takeover","confirmed":"confirmed","suspected":"suspected","content_diff":"Content change",
   "cve_ver":"Known CVE — by version","cve_fp":"Known CVE — by fingerprint","vuln":"Exposure / vulnerability",
   "exposed_svc":"Exposed service","svc_tools":"Exposed tools (AI / low-code / monitoring)","disco_sec":"Content discovery (paths)","supply_sec":"Supply chain (external resources)","pq":"Quantum resilience (TLS)",
   "pq_hybrid":"quantum-safe (hybrid ML-KEM)","pq_classical":"classical — HNDL risk","pq_unknown":"inconclusive",
   "pq_supported":"supported but not selected","pq_classical_neg":"classical negotiated (PQ support undetermined)","pq_browser":"browser gets:","pq_fix":"Fix",
   "pq_kex":"key exchange","pq_cert":"cert","pq_sig":"signature","pq_weak":"⚠ weak certificate (RSA <2048 / SHA-1)","pq_sum":"Quantum resilience",
   "th_port":"Port","th_svc":"Service","th_detail":"Detail","th_rtt":"RTT","tls_san":"TLS SAN",
   "p_silent":"no response – unconfirmed",
   "footer":"sadrobot · domain-recon · authorised targets only",
   "pr_full":"Full","pr_ai":"AI assessment only","pr_cve":"CVE only","pr_php":"PHP CVE","pr_apache":"Apache CVE","pr_conf":"Confluence CVE"},
}
# preset -> (focus, cve-szűrő)
_PRESETS = [("full", ("full", "")), ("cve", ("cve", "")), ("php", ("cve", "php")),
            ("apache", ("cve", "apache")), ("conf", ("cve", "confluence"))]
_BADGE_CLS = {"takeover": "bad", "exposed": "warn", "live": "good", "dead": "muted"}


def _cve_match(v, flt):
    if not flt:
        return True
    hay = (str(v.get("id", "")) + " " + str(v.get("cve", "")) + " " + str(v.get("title", ""))).lower()
    return flt.lower() in hay


# Régi (egynyelvű, HU) findingök EN-re fordítása render-időben – ne kelljen újraszkennelni.
# A leghosszabb/legspecifikusabb kifejezés előre (a sorrend számít).
_HU2EN = [
    ("PHP-CGI argumentuminjekció (RCE)", "PHP-CGI argument injection (RCE)"),
    ("Confluence OGNL-injekció (RCE)", "Confluence OGNL injection (RCE)"),
    ("Confluence jogosultság-megkerülés", "Confluence broken access control"),
    ("Atlassian Confluence észlelve", "Atlassian Confluence detected"),
    ("Kitett phpinfo (információszivárgás)", "Exposed phpinfo (information disclosure)"),
    ("Nyílt Elasticsearch (auth nélkül)", "Open Elasticsearch (no auth)"),
    ("Elérhető Grafana bejelentkezés", "Reachable Grafana login"),
    ("Kitett Apache server-status", "Exposed Apache server-status"),
    ("Nyitott könyvtárlistázás", "Open directory listing"),
    ("Kitett Spring actuator", "Exposed Spring actuator"),
    ("Kitett .git könyvtár", "Exposed .git directory"),
    ("Kitett .env fájl", "Exposed .env file"),
    ("Kitett Prometheus", "Exposed Prometheus"),
    ("Elérhető Kibana", "Reachable Kibana"),
    ("verzió nem olvasható ki – ellenőrizd a", "version not readable – check against"),
    ("verzió alapján, alap konfig érintett", "by version, default config affected"),
    ("alap konfig érintett", "default config affected"),
    ("csak Windows+CGI érintett – ellenőrzendő", "Windows+CGI only – verify"),
    ("csak Windows+CGI – ellenőrzendő", "Windows+CGI only – verify"),
    ("Windows+CGI megerősítve", "Windows+CGI confirmed"),
    ("mod_proxy esetén", "mod_proxy only"),
    ("cluster_name jelen van", "cluster_name present"),
    ("javítva:", "fixed:"),
    ("tartalmaz:", "contains:"),
    (" ellen", ""),
]


def _to_en(s: str) -> str:
    for hu, en in _HU2EN:
        if hu in s:
            s = s.replace(hu, en)
    return s


def _fl(v: dict, lang: str, key: str) -> str:
    """A találat nyelvfüggő mezője (title/evidence): EN-nél a *_en, ha van; különben a HU/alap
    render-időben EN-re fordítva (régi, egynyelvű findingökhöz – nem kell újraszkennelni)."""
    if lang == "en":
        return v.get(key + "_en") or _to_en(v.get(key) or "")
    return v.get(key) or ""


def _host_html(h: dict, t: dict, lang: str = "hu", focus: str = "full", cvefilter: str = "") -> str:
    st = _status(h)
    cls = _BADGE_CLS[st]
    label = t["b_" + ("tk" if st == "takeover" else "exp" if st == "exposed" else st)]
    out = [f'<section class="host {cls}"><h3>{E(h["host"])} <span class="badge {cls}">{label}</span></h3>']
    meta = []
    if h.get("ips"):
        meta.append(t["ip"] + ": " + E(", ".join(h["ips"])))
    if h.get("cname"):
        meta.append(t["cname"] + ": " + E(h["cname"]))
    meta.append(t["source"] + ": " + (t["brute"] if h.get("source_brute") else t["psv"]))
    out.append('<p class="meta">' + " · ".join(meta) + "</p>")

    cves = h.get("cve") or []
    ver_cves = [v for v in cves if (v.get("method") or "version") in ("version", "version-distro") and _cve_match(v, cvefilter)]
    fp_cves = [v for v in cves if v.get("method") == "fingerprint" and _cve_match(v, cvefilter)]

    def _find_list(items, title):
        if not items:
            return
        li = "".join(f'<li class="sev-{E(str(v.get("severity","")))}"><b>{E(str(v.get("severity","")))}:</b> '
                     f'{E(_fl(v, lang, "title"))}{E(_cvetxt(v))}'
                     f'{(" — " + E(_fl(v, lang, "evidence"))) if _fl(v, lang, "evidence") else ""}</li>' for v in items)
        out.append(f'<p><b>{title}:</b></p><ul class="find">{li}</ul>')

    if focus == "cve":
        # csak a (szűrt) CVE-találatok
        _find_list(ver_cves, t["cve_ver"])
        _find_list(fp_cves, t["cve_fp"])
        out.append("</section>")
        return "".join(out)

    # teljes nézet
    info = h.get("ips_info") or []
    if any(i.get("asn") or i.get("ptr") for i in info):
        rows = "".join(f"<tr><td>{E(i.get('ip',''))}</td><td>{E(i.get('ptr') or '—')}</td>"
                       f"<td>{('AS'+E(str(i['asn']))) if i.get('asn') else '—'}</td>"
                       f"<td>{E(i.get('org') or '—')}</td><td>{E(i.get('cc') or '—')}</td></tr>" for i in info)
        out.append('<table class="t"><tr><th>IP</th><th>PTR</th><th>ASN</th><th>Org</th><th>CC</th></tr>' + rows + "</table>")
    if h.get("tech"):
        out.append(f'<p><b>{t["tech"]}:</b> ' + E(", ".join(h["tech"])) + "</p>")
    if h.get("takeover") and h["takeover"].get("service"):
        tk = h["takeover"]
        out.append(f'<p class="warn"><b>{t["takeover"]}:</b> {E(tk["service"])} → {E(tk.get("cname",""))} '
                   f'({E(_tk_txt(tk, lang))})</p>')
    if h.get("content_diff"):
        cd = h["content_diff"]
        out.append(f'<p class="{"warn" if cd["severity"] == "low" else "muted"}"><b>{t["content_diff"]}:</b> '
                   f'{E(_fl(cd, lang, "title"))}</p>')
    _find_list(ver_cves, t["cve_ver"])
    _find_list(fp_cves, t["cve_fp"])
    _find_list(h.get("vuln") or [], t["vuln"])
    if h.get("svc"):
        li = "".join(f'<li class="sev-{E(str(v.get("severity","")))}"><b>{E(str(v.get("severity","")))}:</b> '
                     f'{E(str(v.get("product","")))}{(" " + E(str(v["version"]))) if v.get("version") else ""} — '
                     f'{E(_fl(v, lang, "title"))}{E(_cvetxt(v))}'
                     f'{(" — " + E(_fl(v, lang, "evidence"))) if _fl(v, lang, "evidence") else ""}</li>' for v in h["svc"])
        out.append(f'<p><b>{t["svc_tools"]}:</b></p><ul class="find">{li}</ul>')
    _find_list(h.get("disco") or [], t["disco_sec"])
    _sp = h.get("supply") or {}
    if _sp.get("status") == "ok":
        _find_list(_sp.get("findings") or [], t["supply_sec"])
        _find_list((_sp.get("cve") or [])[:8], t["supply_sec"] + " – CVE")
        if _sp.get("third_parties"):
            out.append(f'<p><b>{t["supply_sec"]}:</b> ' + E(", ".join(x["name"] or x["reg"] for x in _sp["third_parties"][:14])) + "</p>")
    if h.get("exposed_flags"):
        out.append(f'<p><b>{t["exposed_svc"]}:</b> ' + E(", ".join(h["exposed_flags"])) + "</p>")
    _tl = _tls_lines(h, "en" if t is _RT["en"] else "hu")
    if _tl:
        out.append('<p><b>TLS posture:</b> ' + "<br>".join(E(x) for x in _tl) + "</p>")
    pql = _pq_lines(h, t)
    if pql:
        out.append(f'<p><b>{t["pq"]}:</b> ' + "<br>".join(E(x) for x in pql) + "</p>")
        _adv = _pq_advice(h, "en" if t is _RT["en"] else "hu")
        if _adv:
            out.append(f'<p><b>{t["pq_fix"]}:</b> ' + "<br>".join(E(x) for x in _adv)
                       + ' <a href="https://github.com/Nextron-Labs/KEMtrail/blob/main/docs/FINDINGS.md">KEMtrail FINDINGS</a></p>')
    if h.get("ports"):
        rows = ""
        for pp in h["ports"]:
            http = pp.get("http") or {}; tls = pp.get("tls") or {}
            det = []
            if http.get("status"):
                det.append("HTTP " + str(http["status"]))
            for kk in ("server", "powered_by", "title"):
                if http.get(kk):
                    det.append(E(str(http[kk])))
            if pp.get("tech"):
                det.append(E(", ".join(pp["tech"])))
            if tls.get("cn"):
                det.append("CN=" + E(tls["cn"]))
            if pp.get("banner"):
                det.append(E(pp["banner"]))
            rows += (f"<tr><td>{pp['port']}</td><td>{E(pp.get('name','?'))}</td>"
                     f"<td>{' · '.join(str(d) for d in det) or (t['p_silent'] if pp.get('silent') else '—')}</td>"
                     f"<td>{(str(pp['rtt_ms'])+' ms') if pp.get('rtt_ms') is not None else '—'}</td></tr>")
        out.append(f'<table class="t"><tr><th>{t["th_port"]}</th><th>{t["th_svc"]}</th><th>{t["th_detail"]}</th><th>{t["th_rtt"]}</th></tr>' + rows + "</table>")
    if h.get("tls_sans"):
        out.append(f'<p><b>{t["tls_san"]}:</b> ' + E(", ".join(h["tls_sans"])) + "</p>")
    out.append("</section>")
    return "".join(out)


def build_html(scan: dict, hosts: list[dict], lang: str = "hu", focus: str = "full", cve: str = "") -> str:
    t = _RT.get(lang, _RT["hu"])
    lang = lang if lang in _RT else "hu"
    focus = focus if focus in ("cve", "ai") else "full"
    if focus == "ai" and not _has_ai(scan):        # csak AI Recon futásnál van mit mutatni
        focus = "full"
    domain = scan.get("domain", "")
    p = scan.get("posture") or {}
    wc = scan.get("wildcard") or []
    sid = scan.get("id", "")
    n_live = sum(1 for h in hosts if h.get("alive"))
    n_exp = sum(1 for h in hosts if _status(h) == "exposed")
    n_tk = sum(1 for h in hosts if _status(h) == "takeover")
    n_cve = sum(1 for h in hosts if h.get("cve"))
    n_ports = sum(len(h.get("ports", [])) for h in hosts)
    ver = (f"v{scan['version']}" + (f" ({scan['build']})" if scan.get("build") else "")) if scan.get("version") else ""

    def stat(lbl, val):
        return f'<div class="s"><b>{lbl}</b><span>{val}</span></div>'
    stats = stat(t["st_host"], len(hosts)) + stat(t["st_live"], n_live) + stat(t["st_tk"], n_tk) + stat(t["st_exp"], n_exp) \
        + stat(t["st_ports"], n_ports) + (stat(t["st_cve"], n_cve) if n_cve else "")

    pq_sum = _pq_summary_txt(hosts, lang) if focus == "full" else ""
    pq_sum_html = f'<p><b>{t["pq_sum"]}:</b> {E(pq_sum)}</p>' if pq_sum else ""
    posture = ""
    if p and focus == "full":
        def ok(v):
            return f'<span class="ok">{t["present"]}</span>' if v else f'<span class="no">{t["missing"]}</span>'
        posture = (f'<h2>{t["posture"]}</h2><ul class="post">'
                   f'<li>SPF: {ok(p.get("spf_ok"))}</li><li>DMARC: {ok(p.get("dmarc_ok"))}</li>'
                   f'<li>DKIM: {E(", ".join(p.get("dkim") or [])) or t["none"]}</li>'
                   f'<li>CAA: {E(", ".join(p.get("caa") or [])) or t["none"]}</li>'
                   f'<li>MX: {E(", ".join(p.get("mx") or [])) or t["none"]}</li>'
                   f'<li>NS: {E(", ".join(p.get("ns") or [])) or "—"}</li>'
                   f'<li>MTA-STS: {ok(p.get("mta_sts"))}</li><li>TLS-RPT: {ok(p.get("tls_rpt"))}</li>'
                   f'<li>BIMI: {ok(p.get("bimi"))}</li><li>DNSSEC: {E(_dnssec_txt(p, lang))}</li>'
                   + (f'<li class="warn">NS/MX takeover: {E(_deleg_txt(p, lang))}</li>' if p.get("delegation") else "") + '</ul>')
        ml = _mail_lines(p, lang)
        if ml:
            posture += (f'<h3>{"E-mail and DNS: policy assessment" if lang == "en" else "E-mail és DNS: tartalmi értékelés"}</h3>'
                        '<ul class="mailpost">' + "".join(
                            f'<li class="lv-{lv}"><b>{_LVL_MARK[lv]} {E(a)}</b> {E(tx)}</li>' for a, lv, tx in ml) + '</ul>')
        mt = _meta_lines(p, lang)
        if mt:
            posture += (f'<h3>{"Domain registration, security.txt, CAA/DANE, SaaS signals" if lang == "en" else "Domain-regisztráció, security.txt, CAA/DANE, SaaS-jelek"}</h3>'
                        '<ul class="mailpost">' + "".join(
                            f'<li class="lv-{lv}"><b>{_LVL_MARK[lv]} {E(a)}</b> {E(tx)}</li>' for a, lv, tx in mt) + '</ul>')
        ext_l = _ext_lines(scan, lang)
        if ext_l:
            posture += (f'<h2>{"Extended discovery" if lang == "en" else "Bővített felderítés"}</h2><ul class="post">'
                        + "".join(f"<li>{E(x)}</li>" for x in ext_l) + "</ul>")
        lk = _lk_rows(scan)
        if lk:
            posture += (f'<h2>{"Lookalike domains" if lang == "en" else "Megtévesztő domainek"} ({len(lk)})</h2><ul class="post">'
                        + "".join(f'<li><code>{E(x["domain"])}</code>{(" (" + E(x["unicode"]) + ")") if x.get("unicode") else ""} · {E(x["kind"])}{" · MX" if x.get("mx") else ""}</li>' for x in lk[:60])
                        + "</ul>")
        if wc:
            posture += f'<p class="warn">{t["wildcard"]}: {E(", ".join(wc))}</p>'

    seo_html = _seo_html(scan.get("seo"), lang) if focus == "full" else ""
    cvefilter = cve.strip()
    if focus == "ai":
        body = ""
    elif focus == "cve":
        shown = [h for h in hosts if any(_cve_match(v, cvefilter) for v in (h.get("cve") or []))]
        shown.sort(key=lambda h: h["host"])
        body = ("".join(_host_html(h, t, lang, "cve", cvefilter) for h in shown)
                if shown else f'<p class="meta">—</p>')
    else:
        order = {"takeover": 0, "exposed": 1, "live": 2, "dead": 3}
        attn = sorted([h for h in hosts if _status(h) in ("takeover", "exposed")], key=lambda h: (order[_status(h)], h["host"]))
        live = sorted([h for h in hosts if _status(h) == "live"], key=lambda h: h["host"])
        dead = sorted([h for h in hosts if _status(h) == "dead"], key=lambda h: h["host"])
        body = ""
        if attn:
            body += f'<h2>{t["attn"]}</h2>' + "".join(_host_html(h, t, lang) for h in attn)
        if live:
            body += f'<h2>{t["live"]}</h2>' + "".join(_host_html(h, t, lang) for h in live)
        if dead:
            body += f'<h2>{t["dead"]}</h2><p class="meta">' + E(", ".join(h["host"] for h in dead)) + "</p>"

    # vezérlősor: nyelv + tartalom-preset (újratölt szerveroldalon)
    def _link(href, text, active):
        return f'<a class="pill{" on" if active else ""}" href="{href}">{text}</a>'
    langbar = _link(f"/report?id={E(sid)}&lang=hu&focus={focus}&cve={E(cvefilter)}", "HU", lang == "hu") \
        + _link(f"/report?id={E(sid)}&lang=en&focus={focus}&cve={E(cvefilter)}", "EN", lang == "en")
    presetbar = "".join(_link(f"/report?id={E(sid)}&lang={lang}&focus={fc}&cve={E(cf)}",
                              t["pr_" + name], focus == fc and cvefilter.lower() == cf.lower())
                        for name, (fc, cf) in ([("ai", ("ai", ""))] if _has_ai(scan) else []) + _PRESETS)

    return f"""<!doctype html><html lang="{lang}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow">
<title>{t["doc"]} — {E(domain)}</title>
<link rel="icon" href="/static/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/static/report.css">
<script src="/static/report-print.js" defer></script></head>
<body><div class="page">
<div class="bar no-print"><a href="/#{E(sid)}">{t["back"]}</a>
<a class="dl" href="/api/export/{E(sid)}.pdf?lang={lang}&focus={focus}&cve={E(cvefilter)}">{t["pdf"]}</a>
<button id="print" type="button">{t["print"]}</button>
<a href="/api/export/{E(sid)}.md">{t["md"]}</a>
<span class="pills">{langbar}</span></div>
<div class="bar no-print"><span class="lbl">{t["content"]}:</span><span class="pills">{presetbar}</span></div>
<header><div class="brand">SADROBOT // RECON</div>
<h1>{t["title"]} {E(domain)}</h1>
<p class="sub">{_fmt_dt(scan.get('created'))} · {ver} · {t["passive"]}: {E(str(scan.get('status','?')))} · {t["active"]}: {E(str(scan.get('active_status','none')))} · {t["cve"]}: {E(str(scan.get('cve_status','none')))}</p></header>
<div class="stats">{stats}</div>
{pq_sum_html}
{_ai_html(scan.get("ai"), lang, hosts) if focus != "cve" else ""}
{_grouped_html(_grouped(hosts, lang, cvefilter if focus == "cve" else None), lang) if focus != "ai" else ""}
{posture}
{seo_html}
{body}
<footer>{t["footer"]}</footer>
</div></body></html>"""


# ---------------- Szerveroldali PDF (reportlab) – nyomtatás nélkül letölthető ----------------
def build_pdf(scan: dict, hosts: list[dict], lang: str = "hu", focus: str = "full", cve: str = "") -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import mm
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether

    t = _RT.get(lang, _RT["hu"])
    focus = focus if focus in ("cve", "ai") else "full"
    if focus == "ai" and not _has_ai(scan):        # csak AI Recon futásnál van mit mutatni
        focus = "full"
    if focus == "ai":                               # saját, az /ai felülethez illő dizájn
        from app import aipdf
        return aipdf.build(scan, hosts, lang)
    cvefilter = (cve or "").strip()
    DARK, ACCENT, MUTED = colors.HexColor("#0E2733"), colors.HexColor("#0B8FA0"), colors.HexColor("#6a7b89")
    SEVC = {"critical": colors.HexColor("#c0392b"), "high": colors.HexColor("#c0392b"),
            "medium": colors.HexColor("#9a5b00"), "low": colors.HexColor("#9a5b00")}
    ss = getSampleStyleSheet()
    S = {
        "brand": ParagraphStyle("brand", parent=ss["Normal"], fontName="Helvetica-Bold", fontSize=8,
                                textColor=ACCENT, spaceAfter=2, leading=10),
        "title": ParagraphStyle("title", parent=ss["Title"], fontName="Helvetica-Bold", fontSize=18,
                                textColor=DARK, spaceAfter=2, leading=21),
        "meta": ParagraphStyle("meta", parent=ss["Normal"], fontSize=8.5, textColor=MUTED, spaceAfter=8),
        "h2": ParagraphStyle("h2", parent=ss["Normal"], fontName="Helvetica-Bold", fontSize=11, textColor=DARK,
                             spaceBefore=12, spaceAfter=5, leading=14),
        "h3": ParagraphStyle("h3", parent=ss["Normal"], fontName="Helvetica-Bold", fontSize=11, spaceAfter=2),
        "n": ParagraphStyle("n", parent=ss["Normal"], fontSize=9.5, leading=13, spaceAfter=1),
        "sm": ParagraphStyle("sm", parent=ss["Normal"], fontSize=8.5, textColor=MUTED, spaceAfter=3),
        "find": ParagraphStyle("find", parent=ss["Normal"], fontSize=9.5, leading=13, leftIndent=8, spaceAfter=1),
    }

    def P(s, st="n"):
        return Paragraph(E(str(s)), S[st])

    story = [Paragraph("SADROBOT // RECON", S["brand"]),
             Paragraph(f'{E(t["title"])} {E(scan.get("domain",""))}', S["title"])]
    ver = (f"v{scan['version']}" + (f" ({scan['build']})" if scan.get("build") else "")) if scan.get("version") else ""
    story.append(Paragraph(f'{_fmt_dt(scan.get("created"))} &middot; {E(ver)} &middot; '
                           f'{t["passive"]}: {E(str(scan.get("status","?")))} &middot; {t["active"]}: {E(str(scan.get("active_status","none")))} '
                           f'&middot; {t["cve"]}: {E(str(scan.get("cve_status","none")))}', S["meta"]))

    n_live = sum(1 for h in hosts if h.get("alive"))
    n_exp = sum(1 for h in hosts if _status(h) == "exposed")
    n_tk = sum(1 for h in hosts if _status(h) == "takeover")
    n_cve = sum(1 for h in hosts if h.get("cve"))
    n_ports = sum(len(h.get("ports", [])) for h in hosts)
    cells = [(t["st_host"], len(hosts)), (t["st_live"], n_live), (t["st_tk"], n_tk),
             (t["st_exp"], n_exp), (t["st_ports"], n_ports)] + ([(t["st_cve"], n_cve)] if n_cve else [])
    tbl = Table([[Paragraph(f'<font size=8 color="#6a7b89">{E(l.upper())}</font><br/><font size=15><b>{v}</b></font>', S["n"]) for l, v in cells]],
                colWidths=[(170 * mm) / len(cells)] * len(cells))
    tbl.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#dfe6ec")),
                             ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dfe6ec")),
                             ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                             ("LEFTPADDING", (0, 0), (-1, -1), 8)]))
    story += [tbl, Spacer(1, 8)]
    if focus == "full" and _pq_summary_txt(hosts, lang):
        story += [Paragraph(f'<b>{E(t["pq_sum"])}:</b> {E(_pq_summary_txt(hosts, lang))}', S["n"]), Spacer(1, 6)]

    ai = scan.get("ai")
    if ai and focus != "cve" and (ai.get("summary") or ai.get("conclusions")):
        en = lang == "en"
        story.append(Paragraph("AI Recon assessment" if en else "AI Recon elemzés", S["h2"]))
        story.append(P(f'{ai.get("model") or ""} · USD {float(ai.get("spent_usd") or 0):.2f}', "sm"))
        for f in _ai_conclusions(ai, hosts):
            c = SEVC.get(f.get("severity"), MUTED)
            story.append(Paragraph(f'<font color="{c.hexval().replace("0x", "#")}"><b>[{E(str(f.get("severity")))}]</b></font> '
                                   f'<b>{E(_who(f, lang))}</b> — {E(str(f.get("title") or ""))}', S["find"]))
        for kind, text in _ai_blocks(ai.get("summary") or ""):
            body = _ai_inline(text).replace("<code>", '<font face="Courier">').replace("</code>", "</font>")
            if kind == "h":
                story.append(Paragraph(body, S["h3"]))
            elif kind == "li":
                story.append(Paragraph("• " + body, S["find"]))
            else:
                story.append(Paragraph(body, S["n"]))
        story.append(Spacer(1, 8))

    grp = _grouped(hosts, lang, cvefilter if focus == "cve" else None) if focus != "ai" else []
    if grp:
        gt, gn, gc = _GRP.get(lang, _GRP["hu"])
        story += [Paragraph(f"{E(gt)} ({len(grp)})", S["h2"]), P(gn, "sm")]
        rows = [[Paragraph(f'<font size=7.5 color="#6a7b89"><b>{E(c.upper())}</b></font>', S["n"]) for c in gc]]
        for r in grp:
            c = SEVC.get(r.get("severity"), MUTED).hexval().replace("0x", "#")
            ips = ", ".join(r["ips"][:2]) + (f" +{len(r['ips']) - 2}" if len(r["ips"]) > 2 else "")
            rows.append([Paragraph(f'<font size=8 color="{c}"><b>{E(str(r.get("severity") or "").upper())}</b></font>', S["n"]),
                         Paragraph(f'<font size=8.5>{E((r.get("title") or r.get("id") or "") + _cvetxt(r))}</font>', S["n"]),
                         Paragraph(f'<font size=8.5>{E(ipgroup.label(r, lang) if len(r["names"]) > 1 else r["host"])}</font>', S["n"]),
                         Paragraph(f'<font size=8 face="Courier">{E(ips or "—")}</font>', S["n"]),
                         Paragraph(f'<font size=8>{E(ipgroup.sample(r))}</font>', S["n"])])
        gtbl = Table(rows, colWidths=[22 * mm, 56 * mm, 28 * mm, 28 * mm, 48 * mm], repeatRows=1)
        gtbl.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, -1), 0.4, colors.HexColor("#e3e9ee")),
                                  ("VALIGN", (0, 0), (-1, -1), "TOP"),
                                  ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]))
        story += [gtbl, Spacer(1, 8)]

    p = scan.get("posture") or {}
    if p and focus == "full":
        story.append(Paragraph(E(t["posture"]), S["h2"]))
        def ok(v):
            return t["present"] if v else t["missing"]
        for lab, val in (("SPF", ok(p.get("spf_ok"))), ("DMARC", ok(p.get("dmarc_ok"))),
                         ("DKIM", ", ".join(p.get("dkim") or []) or t["none"]),
                         ("CAA", ", ".join(p.get("caa") or []) or t["none"]),
                         ("MX", ", ".join(p.get("mx") or []) or t["none"]),
                         ("NS", ", ".join(p.get("ns") or []) or "—"),
                         ("MTA-STS", ok(p.get("mta_sts"))), ("TLS-RPT", ok(p.get("tls_rpt"))),
                         ("BIMI", ok(p.get("bimi"))), ("DNSSEC", _dnssec_txt(p, lang)),
                         *((("Extended discovery" if lang == "en" else "Bővített felderítés"), x) for x in _ext_lines(scan, lang)),
                         (("Lookalike domains" if lang == "en" else "Megtévesztő domainek"),
                          ", ".join(x["domain"] for x in _lk_rows(scan)[:40]) or "—")):
            story.append(Paragraph(f'<b>{E(lab)}:</b> {E(val)}', S["n"]))
        ml = _mail_lines(p, lang)
        if ml:
            story.append(Paragraph(E("E-mail and DNS: policy assessment" if lang == "en" else "E-mail és DNS: tartalmi értékelés"), S["h2"]))
            tag = {"ok": "OK", "warn": "WARN" if lang == "en" else "FIGY", "bad": "ERR" if lang == "en" else "HIBA", "info": "INFO"}
            for a, lv, tx in ml:
                story.append(Paragraph(f"<b>{E(a)}</b> [{tag[lv]}] {E(tx)}", S["n"]))
        mt = _meta_lines(p, lang)
        if mt:
            story.append(Paragraph(E("Domain registration, security.txt, CAA/DANE, SaaS signals" if lang == "en" else "Domain-regisztráció, security.txt, CAA/DANE, SaaS-jelek"), S["h2"]))
            tag = {"ok": "OK", "warn": "WARN" if lang == "en" else "FIGY", "bad": "ERR" if lang == "en" else "HIBA", "info": "INFO"}
            for a, lv, tx in mt:
                story.append(Paragraph(f"<b>{E(a)}</b> [{tag[lv]}] {E(tx)}", S["n"]))
        if scan.get("wildcard"):
            story.append(Paragraph(f'<b>{t["wildcard"]}:</b> {E(", ".join(scan["wildcard"]))}', S["n"]))
    sv = _seo_view(scan.get("seo"), lang) if focus == "full" else None
    if sv:
        story.append(Paragraph(E(sv["T"]["h"]), S["h2"]))
        for st in sv["sites"]:
            head = st["url"] + (f' — {sv["T"]["score"]}: {st["overall"]}/100' if st["overall"] is not None else "")
            story.append(Paragraph(f'<b>{E(head)}</b>', S["n"]))
            if st["cats"]:
                story.append(Paragraph(E(st["cats"]), S["n"]))
            for sev, title, ev in st["findings"][:40]:
                story.append(Paragraph(f'• <b>{E(sev)}</b> {E(title)}' + (f' — {E(ev[:220])}' if ev else ""), S["n"]))
        for q in sv["quick"]:
            story.append(Paragraph(E(f'{q["url"]} — HTTP {q["status"]} · {q["title"] or "–"} · {q["words"]} {sv["T"]["words"]}'
                                     + (f' — {"; ".join(q["issues"])}' if q["issues"] else "")), S["n"]))
        story.append(Paragraph(f'<i>{E(sv["T"]["nm"])}</i>', S["n"]))

    def host_flow(h):
        st = _status(h)
        lab = t["b_" + ("tk" if st == "takeover" else "exp" if st == "exposed" else st)]
        fl = [Paragraph(f'{E(h["host"])} &nbsp;<font size=8 color="#6a7b89">[{E(lab)}]</font>', S["h3"])]
        m = []
        if h.get("ips"):
            m.append(f'{t["ip"]}: {E(", ".join(h["ips"][:6]))}')
        if h.get("cname"):
            m.append(f'{t["cname"]}: {E(h["cname"])}')
        fl.append(Paragraph(" &middot; ".join(m) or "&nbsp;", S["sm"]))
        cves = h.get("cve") or []
        verc = [v for v in cves if (v.get("method") or "version") in ("version", "version-distro") and _cve_match(v, cvefilter)]
        fpc = [v for v in cves if v.get("method") == "fingerprint" and _cve_match(v, cvefilter)]

        def finds(items, label):
            if not items:
                return
            fl.append(Paragraph(f'<b>{E(label)}:</b>', S["n"]))
            for v in items:
                col = SEVC.get(v.get("severity"), colors.black).hexval()[2:]
                cveid = E(_cvetxt(v))
                evt = _fl(v, lang, "evidence")
                ev = f' — {E(evt)}' if evt else ""
                fl.append(Paragraph(f'&bull; <font color="#{col}"><b>{E(v.get("severity",""))}:</b></font> '
                                    f'{E(_fl(v, lang, "title"))}{cveid}{ev}', S["find"]))
        finds(verc, t["cve_ver"])
        finds(fpc, t["cve_fp"])
        if focus == "full":
            if h.get("tech"):
                fl.append(Paragraph(f'<b>{t["tech"]}:</b> {E(", ".join(h["tech"]))}', S["n"]))
            finds(h.get("vuln") or [], t["vuln"])
            if h.get("svc"):
                fl.append(Paragraph(f'<b>{t["svc_tools"]}:</b>', S["n"]))
                for v in h["svc"]:
                    col = SEVC.get(v.get("severity"), colors.black).hexval()[2:]
                    cveid = E(_cvetxt(v))
                    evt = _fl(v, lang, "evidence")
                    ev = f' — {E(evt)}' if evt else ""
                    ver = f' {E(str(v["version"]))}' if v.get("version") else ""
                    fl.append(Paragraph(f'&bull; <font color="#{col}"><b>{E(v.get("severity",""))}:</b></font> '
                                        f'{E(str(v.get("product","")))}{ver} — {E(_fl(v, lang, "title"))}{cveid}{ev}', S["find"]))
            if h.get("exposed_flags"):
                fl.append(Paragraph(f'<b>{t["exposed_svc"]}:</b> {E(", ".join(h["exposed_flags"]))}', S["n"]))
            _tl = _tls_lines(h, "en" if t is _RT["en"] else "hu")
            if _tl:
                fl.append(Paragraph('<b>TLS posture:</b> ' + "<br/>".join(E(x) for x in _tl), S["n"]))
            pql = _pq_lines(h, t)
            if pql:
                fl.append(Paragraph(f'<b>{t["pq"]}:</b> ' + "<br/>".join(E(x) for x in pql), S["n"]))
                _adv = _pq_advice(h, "en" if t is _RT["en"] else "hu")
                if _adv:
                    fl.append(Paragraph(f'<b>{t["pq_fix"]}:</b> ' + "<br/>".join(E(x) for x in _adv), S["n"]))
            if h.get("ports"):
                rows = [[P(t["th_port"], "sm"), P(t["th_svc"], "sm"), P(t["th_detail"], "sm"), P(t["th_rtt"], "sm")]]
                for pp in h["ports"]:
                    http = pp.get("http") or {}; tls = pp.get("tls") or {}
                    det = []
                    if http.get("status"):
                        det.append("HTTP " + str(http["status"]))
                    for kk in ("server", "powered_by", "title"):
                        if http.get(kk):
                            det.append(str(http[kk]))
                    if tls.get("cn"):
                        det.append("CN=" + tls["cn"])
                    if pp.get("banner"):
                        det.append(pp["banner"])
                    rows.append([P(pp["port"]), P(pp.get("name", "?")),
                                 P(" · ".join(str(d) for d in det)[:200] or (t["p_silent"] if pp.get("silent") else "—")),
                                 P((str(pp["rtt_ms"]) + " ms") if pp.get("rtt_ms") is not None else "—")])
                pt = Table(rows, colWidths=[14 * mm, 26 * mm, 110 * mm, 20 * mm])
                pt.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, -1), 0.4, colors.HexColor("#e3e9ee")),
                                        ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]))
                fl += [Spacer(1, 2), pt]
        fl.append(Spacer(1, 8))
        return KeepTogether(fl)

    if focus == "ai":
        pass                                    # csak az AI-elemzés (fent) – egyszerűsített riport
    elif focus == "cve":
        shown = sorted([h for h in hosts if any(_cve_match(v, cvefilter) for v in (h.get("cve") or []))], key=lambda h: h["host"])
        story.append(Paragraph(t["cve"], S["h2"]))
        if shown:
            for h in shown:
                story.append(host_flow(h))
        else:
            story.append(Paragraph("—", S["n"]))
    else:
        order = {"takeover": 0, "exposed": 1, "live": 2, "dead": 3}
        attn = sorted([h for h in hosts if _status(h) in ("takeover", "exposed")], key=lambda h: (order[_status(h)], h["host"]))
        live = sorted([h for h in hosts if _status(h) == "live"], key=lambda h: h["host"])
        dead = sorted([h for h in hosts if _status(h) == "dead"], key=lambda h: h["host"])
        if attn:
            story.append(Paragraph(t["attn"], S["h2"]))
            story += [host_flow(h) for h in attn]
        if live:
            story.append(Paragraph(t["live"], S["h2"]))
            story += [host_flow(h) for h in live]
        if dead:
            story.append(Paragraph(t["dead"], S["h2"]))
            story.append(Paragraph(E(", ".join(h["host"] for h in dead)), S["sm"]))

    story += [Spacer(1, 10), Paragraph(f'<font size=8 color="#6a7b89">{E(t["footer"])}</font>', S["n"])]
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, topMargin=14 * mm, bottomMargin=14 * mm,
                            leftMargin=14 * mm, rightMargin=14 * mm, title=f'{t["doc"]} — {scan.get("domain","")}')
    doc.build(story)
    return buf.getvalue()
