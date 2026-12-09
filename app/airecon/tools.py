"""AI Recon eszközréteg: az ügynök által hívható eszközök sémája és végrehajtása.

Minden eszköz a meglévő motor (engine.Engine) fázisait hívja, ugyanazokkal a GET-only / TCP-connect
ellenőrzésekkel, mint a klasszikus recon. Nincs shell, nincs szabad HTTP-kérés. A hatókört (`scope.py`)
itt kényszerítjük ki: az ügynök kérése elutasítva jön vissza, ha sérti a szabályt.

`TOOLS` = az API-nak küldött eszközlista (fix sorrend → prompt cache), `run_tool()` = végrehajtás.
Az eredmény mindig JSON-szerializálható dict; hiba esetén {"error": "..."} (az ügynök eszközhibaként kapja).
"""
from __future__ import annotations

import ipaddress
import json
import re

from app import engine as _engine
from app import edge, orgip, routing, takeover
from app.airecon import coverage as cov
from app.airecon.scope import ACTIVE, APPROVAL, PASSIVE, Scope, ip_class, may_portscan, normalize_target
from app.psl import registrable
from app.airecon import harness

MAX_HOSTS_PER_CALL = 50
MAX_FULL_SCAN_HOSTS = 20
MAX_CIDR_ADDRS = 256
PAGE = 100
_DETAIL_CAP = 12000


class ToolContext:
    """Egy futás közös állapota: DB, a scan-rekord, a hatókör és a motor-opciók."""

    def __init__(self, db, scan_id: str, scope: Scope, opts: dict | None = None):
        self.db = db
        self.scan_id = scan_id
        self.scope = scope
        self.opts = opts or {}
        self._cov: cov.Coverage | None = None
        self.supply_third: set[str] = set()      # az ellátási lánc térképen látott harmadik fél domainek: csak passzív

    @property
    def cov(self) -> cov.Coverage:
        """A futás lefedettségi jelölései (lásd coverage.py); a scan-azonosító egyben a futás azonosítója."""
        if self._cov is None:
            self._cov = cov.Coverage(self.db, self.scan_id, self.scope.seeds)
        return self._cov

    def engine(self, **override) -> _engine.Engine:
        s = self.db.get_scan(self.scan_id)
        return _engine.Engine(self.db, self.scan_id, s["domain"], {**(s.get("opts") or {}), **self.opts, **override})

    def host(self, name: str) -> dict | None:
        for h in self.db.hosts(self.scan_id):
            if h["host"] == name:
                return h
        return None


# ------------------------------- sémák -------------------------------
def _schema(props: dict) -> dict:
    props = {"intent": {"type": "string", "description": "One sentence: why you call this tool now."},
             "goal_id": {"type": "integer", "description": "The goal this call works on (0 = the overall goal)."},
             **props}
    return {"type": "object", "properties": props, "required": list(props), "additionalProperties": False}


_HOSTS = {"type": "array", "items": {"type": "string"}, "description": f"Hostnames from the inventory (max {MAX_HOSTS_PER_CALL})."}
_FROM = {"type": "string", "description": "Inventory host whose data led you to this target; empty string if it comes from the seed."}

OPTIN_TOOLS = {"dns_active_checks", "udp_probes"}     # csak `dns_udp_probes` opt-in futásban kerülnek az ügynök elé

TOOLS = [
    {"name": "inventory",
     "description": "List the current inventory compactly: host, IPs, ASN/org, alive, open ports, finding counts, "
                    "expansion depth, and whether its IPs are CDN/cloud (not port-scanned). Paged by 100.",
     "input_schema": _schema({
         "filter": {"type": "string", "enum": ["all", "alive", "unscanned", "findings", "cdn_cloud"]},
         "page": {"type": "integer", "description": "0-based page number."}})},
    {"name": "host_details",
     "description": "Full record of one inventory host: DNS, IPs with ASN/org, ports with fingerprints, TLS, "
                    "exposure/CVE/exposed-tool findings.",
     "input_schema": _schema({"host": {"type": "string"}})},
    {"name": "discover_subdomains",
     "description": "Passive subdomain discovery (certificate transparency + passive sources, wildcard check) for "
                    "the given domains; new hosts are resolved, enriched and added to the inventory.",
     "input_schema": _schema({"domains": {"type": "array", "items": {"type": "string"}}, "from_host": _FROM})},
    {"name": "dns_probe",
     "description": "Resolve ~130 common subdomain names (www, api, app, admin, dev, staging, vpn, mail, ...) under the "
                    "given domains. Use it when certificate-transparency discovery finds little, e.g. because the "
                    "domain only uses a wildcard certificate. Wildcard DNS answers are filtered out; found hosts "
                    "are added to the inventory. DNS queries only.",
     "input_schema": _schema({"domains": {"type": "array", "items": {"type": "string"}}, "from_host": _FROM})},
    {"name": "lookalike_domains",
     "description": "Find registered lookalike / typosquat domains of a domain (omission, swap, homoglyph, TLD swap, brand+phishing keyword combos such as brand-login, Cyrillic look-alike IDN / punycode, ...) "
                    "with DNS only. These domains belong to third parties: report them as brand / phishing risk, never "
                    "scan or add them to the inventory.",
     "input_schema": _schema({"domain": {"type": "string"}})},
    {"name": "dns_email_posture",
     "description": "Interpreted e-mail and DNS policy of a domain, not yes/no flags: SPF (record count, include/redirect "
                    "chain with the 10-lookup limit, all qualifier), DMARC (p/sp/pct, enforcement state, report "
                    "addresses and external authorization), DKIM key type/size for guessable selectors (absence is not "
                    "proof), MTA-STS policy file (mode, mx coverage, max_age), TLS-RPT addresses and DNSSEC chain "
                    "consistency (DS without DNSKEY etc.). DNS plus one policy-file GET; sends no mail.",
     "input_schema": _schema({"domain": {"type": "string"}})},
    {"name": "domain_meta",
     "description": "Public, key-less domain metadata, facts only (no vulnerability claims): security.txt validity on the apex and "
                    "www (RFC 9116: Contact, Expires, Policy/Encryption, PGP signature, HTTPS), domain registration from RDAP "
                    "(expiry, registrar, status codes, name servers; some ccTLDs have no RDAP), CAA semantics (who may issue, "
                    "iodef, whether the CA actually serving the site is allowed), DANE/TLSA on the MX hosts and SaaS tenant "
                    "signals (Microsoft 365/Entra, Google Workspace, Okta/Auth0). A few DNS queries and GETs; complements "
                    "dns_email_posture.",
     "input_schema": _schema({"domain": {"type": "string"}})},
    {"name": "cloud_buckets",
     "description": "Check public cloud storage names derived from the organization (AWS S3, Google Cloud Storage, Azure Blob): "
                    "exists / private / publicly listable. The seed domain's name is always used; add other names such as the "
                    "company or product name. No object is downloaded. A name match does not prove ownership.",
     "input_schema": _schema({"keywords": {"type": "array", "items": {"type": "string"}}})},
    {"name": "code_search",
     "description": "Search public code for the domain on several providers (GitHub; GitLab; Codeberg): repositories that mention "
                    "it, hostnames found there (leads for discover/add_targets) and masked secret patterns. Providers "
                    "that need a key are skipped without one (see `sources`); GitLab/Codeberg name matches ('repo-name') "
                    "only match the brand in the repository name. `ownership` is a namespace-name match, not proof. "
                    "Never test a found credential.",
     "input_schema": _schema({"domain": {"type": "string"}})},
    {"name": "related_domains",
     "description": "Find domains likely related to the organization: other domains on its own name servers, domains "
                    "sharing its certificates, and other domains in the inventory's TLS certificates. Related is not "
                    "owned: check (e.g. discover_subdomains, whois-like naming) before treating one as in scope.",
     "input_schema": _schema({"domain": {"type": "string"}})},
    {"name": "mobile_app_inventory",
     "description": "Passive mobile-app inventory of an in-scope domain: Android packages (assetlinks.json) and iOS "
                    "team/bundle IDs (apple-app-site-association) from the domain's well-known files (a few GETs on the "
                    "apex, www and live hosts), then Apple's public iTunes API for name, seller, version and last "
                    "update. Optional `keywords` (organization name) add an App Store name search; those hits are "
                    "'name match, unconfirmed' and never proof of ownership. Google Play pages are not read, no app "
                    "is downloaded or decompiled. Findings are review leads (seller differs, not updated for 2+ years, "
                    "well-known misconfiguration), never an assertion of impersonation.",
     "input_schema": _schema({"domain": {"type": "string"}, "keywords": {"type": "array", "items": {"type": "string"}}})},
    {"name": "org_ip_lookup",
     "description": "Look up registered and BGP-announced IP ranges for a company name, ASN (AS1234) or domain "
                    "(RIPE, ARIN, RIPEstat, PeeringDB). Read-only: nothing is added to the inventory.",
     "input_schema": _schema({"query": {"type": "string"}})},
    {"name": "add_targets",
     "description": f"Add hosts, IPs or CIDRs (up to {MAX_CIDR_ADDRS} addresses each) to the inventory. They are "
                    "resolved and enriched, not scanned.",
     "input_schema": _schema({"targets": {"type": "array", "items": {"type": "string"}}, "from_host": _FROM})},
    {"name": "port_scan",
     "description": "Active phase on the given hosts: TCP-connect port scan, HTTP/TLS/banner fingerprint, exposure "
                    "and app-hygiene checks (GET only), followed automatically by the version-based CVE check "
                    "on all given hosts. On IPs of CDNs and large clouds there is no port scan: only web ports 443/80 are checked by host name (TLS, PQ, fingerprint, CVE run there). "
                    "Profile 'service' (~60 ports) is the default; 'common' (~1100) for hosts worth a closer look. "
                    f"'full' (1-65535) can take hours per filtered host: only if the run allows it, max "
                    f"{MAX_FULL_SCAN_HOSTS} hosts per call.",
     "input_schema": _schema({"hosts": _HOSTS, "profile": {"type": "string", "enum": ["service", "common", "full"]}})},
    {"name": "cve_check",
     "description": "Known-CVE check on the given hosts from version headers, fingerprints and service banners "
                    "(banners need a prior port_scan). Version-based, no exploitation. port_scan already runs it; "
                    "use this for hosts that were not port-scanned.",
     "input_schema": _schema({"hosts": _HOSTS})},
    {"name": "exposed_tools",
     "description": "Identify exposed AI, low-code and monitoring tools (Ollama, Open WebUI, Flowise, Langflow, n8n, "
                    "Grafana, Prometheus, Portainer, ...) on the given hosts: version, open access, known CVEs.",
     "input_schema": _schema({"hosts": _HOSTS})},
    {"name": "takeover_verify",
     "description": "Subdomain-takeover check with provider-specific rules (GitHub Pages, Heroku, S3, Azure, Fastly, Netlify, "
                    "Shopify, ...): CNAME target (NXDOMAIN) plus one GET for the provider's error page. Status per host: "
                    "likely_claimable | provider_error_page | dangling | not_claimable | inconclusive (inconclusive is NOT "
                    "'safe'). Also returns NS/MX delegation problems (name server or mail host that does not resolve or "
                    "sits on an unregistered domain) for the registrable domains of the given hosts. DNS and GET only; "
                    "nothing is claimed or registered.",
     "input_schema": _schema({"hosts": _HOSTS})},
    {"name": "waf_cdn_origin",
     "description": "Identify the CDN/WAF edge provider of the domain's inventory hosts (CNAME, ASN, response headers) and "
                    "list possible origin servers from inventory data only: a non-edge host whose certificate covers the "
                    "edge-fronted name, with the same favicon, an origin-like name or the same title. Candidates are "
                    "review leads (scope as already decided by the scope gate): they are never added to the inventory "
                    "or scanned by this tool. No new requests.",
     "input_schema": _schema({"domain": {"type": "string"}})},
    {"name": "routing_posture",
     "description": "RPKI / BGP routing posture of the public IPs of the inventory (or of the given hosts): announcing prefix, "
                    "origin AS, RPKI validity (valid / invalid / not-found / unknown), multiple origin ASes (MOAS) and "
                    "more-specific announcements. Source: RIPEstat Data API (only IP addresses leave the machine, nothing "
                    "touches the target). unknown means the source did not answer, never a finding. RPKI-invalid is high; "
                    "a missing ROA is informational (often the hosting provider's prefix).",
     "input_schema": _schema({"hosts": {**_HOSTS, "description": _HOSTS["description"] + " Empty list = all inventory hosts."}})},
    {"name": "api_inventory",
     "description": "One-place API inventory for the given hosts: public OpenAPI/Swagger specs (endpoint, write-operation and "
                    "unauthenticated-write counts, declared auth schemes), GraphQL endpoint presence (read-only {__typename} "
                    "GET, introspection on/off), OIDC/OAuth metadata (flows, PKCE), JWKS, and what earlier phases found "
                    "(source maps, spec findings). GET only; no endpoint is called. Run it on hosts that look like APIs or "
                    "gateways, or after content_discovery.",
     "input_schema": _schema({"hosts": _HOSTS})},
    {"name": "supply_chain_map",
     "description": "Supply-chain map of the given live web hosts: external scripts, stylesheets and iframes of the home page "
                    "(max 2 GETs per host; script files are not downloaded), grouped by third party and known provider, "
                    "Subresource Integrity coverage, versioned library URLs matched against the local vulnerability "
                    "database, the CSP's script/connect/frame sources (too broad ones flagged) and SaaS endpoints "
                    "(analytics, chat, payment, identity: facts only). Most important result: 'unowned' external "
                    "domains (NXDOMAIN and unregistered / expired / dangling at a takeover-prone provider), because "
                    "whoever acquires one can run code on the target. Third-party domains get DNS and RDAP lookups "
                    "only; they are never scanned, and add_targets for them stays passive. Run it on live web hosts, "
                    "especially the main sites and login / payment pages.",
     "input_schema": _schema({"hosts": _HOSTS})},
    {"name": "dns_active_checks",
     "description": "OPT-IN, legally sensitive active DNS checks. Only available when the operator enabled them for this run "
                    "(written authorization). For each given registered (apex) domain whose scope decision is active_allowed: "
                    "one AXFR attempt per authoritative nameserver (only whether it is allowed, record count, a few sample names), "
                    "the DNSSEC denial type (NSEC = zone walkable, NSEC3; the zone is not walked) and an open-recursion test "
                    "(RD=1 query for an unrelated name). Third-party / shared DNS provider nameservers are never probed. "
                    "Domains that are not active_allowed are skipped. Also tests in-scope hosts with tcp/53 open for open recursion.",
     "input_schema": _schema({"domains": {"type": "array", "items": {"type": "string"},
                                          "description": "Registered (apex) domains from the inventory (max 5)."}})},
    {"name": "udp_probes",
     "description": "OPT-IN, legally sensitive UDP probes. Only available when the operator enabled them for this run "
                    "(written authorization). On the IPs of the given hosts (only active_allowed hosts, never CDN / large cloud IPs): "
                    "IKEv2 IKE_SA_INIT on udp/500 and 4500 with the post-quantum verdict (pq / classical / unknown; ML-KEM via RFC 9370 "
                    "ADDKE; silence is 'unknown', never 'classical'), a root NS query on udp/53 and an NTP client request on udp/123. "
                    "At most 2 packets per port. No SNMP.",
     "input_schema": _schema({"hosts": _HOSTS})},
    {"name": "content_discovery",
     "description": "Service-aware path/content discovery on the given hosts (GET only, baseline-404 aware): probes a "
                    "targeted set of high-signal paths (health, API docs, OIDC/OAuth metadata, common admin/consoles) "
                    "plus product-specific paths inferred from the fingerprint (e.g. Tyk control API, Spring Actuator, "
                    "WordPress REST). Reports reachable paths that differ from the host's 404 baseline and flags admin/"
                    "control surfaces on the public edge. Worth running on API gateways, admin panels, and live web "
                    "hosts with an unclear role; it does not brute-force large wordlists.",
     "input_schema": _schema({"hosts": _HOSTS})},
    {"name": "coverage_matrix",
     "description": "Coverage of this run: for every inventory host, the state of each check (resolve, portscan, "
                    "fingerprint, cve, exposed_tools, content_discovery, tls_pq, posture): done, error, skipped_rule "
                    "(scope / CDN policy), skipped_budget, n_a (not applicable), pending (not run yet). Use it to find "
                    "what is still missing before you finish. 'gaps' lists only hosts with a missing check, 'totals' only "
                    "the per-check counts, 'all' every cell (paged by 100).",
     "input_schema": _schema({"filter": {"type": "string", "enum": ["gaps", "totals", "all"]},
                              "page": {"type": "integer", "description": "0-based page number (filter 'all')."}})},
    {"name": "scope_decision",
     "description": "The scope gate's decision and provenance for hosts or IPs: active_allowed, "
                    "manual_approval_required or passive_only, with the evidence behind it (seed domain, shared TLS "
                    "certificate, shared name server, earlier run, shared IP, RIPE prefix), where it was found "
                    "(found_by, depth) and whether it may be port-scanned. For a name that is not in the inventory it "
                    "answers what the decision would be. Read-only; it does not change any rule.",
     "input_schema": _schema({"targets": {"type": "array", "items": {"type": "string"},
                                           "description": f"Hosts or IPs (max {MAX_HOSTS_PER_CALL})."}})},
    {"name": "tls_posture",
     "description": "Measured quantum resilience and certificate quality per host, structured from the port scan: per "
                    "measured port the protocol (tls / starttls / ssh), verdict (hybrid, pq_supported, classical, "
                    "classical_negotiated, unknown), key exchange, auth (weak = RSA<2048 or MD5/SHA-1) and advice codes. "
                    "Also per port under `tls`: accepted legacy protocols (TLS 1.0/1.1/SSLv3), max version, weak ciphers, forward "
                    "secrecy, certificate (chain valid per system trust store, hostname match, days left, self-signed, "
                    "key/signature, sha256 fingerprint and how many hosts share it), HSTS (max-age/includeSubDomains/"
                    "preload) and OCSP stapling (null = not observable, e.g. TLS 1.3-only). "
                    "Hosts without a measurement say why (not scanned, CDN policy, no TLS/SSH service).",
     "input_schema": _schema({"hosts": _HOSTS})},
]
TOOL_NAMES = [t["name"] for t in TOOLS]


# ------------------------------- segédek -------------------------------
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _vulndb_groups(fs: list[dict]) -> list[dict]:
    """A vulndb verzió-illesztésének CVE-i termék+verziónként EGY leletté (egy elavult Apache 69 CVE-je egy kockázat):
    a legsúlyosabb súlyosság, a darabszám súlyosságonként, és a legfontosabb CVE-k (KEV előbb, aztán EPSS, súlyosság).
    Így az ügynök, a kritikus-számláló, a riport és a fázis-részletek korlátja sem fullad bele."""
    groups: dict[tuple, list[dict]] = {}
    for f in fs:
        label = f.get("product") or str(f.get("title_en") or f.get("title") or "").split(" – ")[0]
        groups.setdefault((label, f.get("method") or "version"), []).append(f)
    out = []
    for (label, method), items in groups.items():
        items.sort(key=lambda f: (not f.get("kev"), -(f.get("epss") or 0), _SEV_RANK.get(f.get("severity"), 5), f.get("cve") or ""))
        sev = min((f.get("severity") for f in items), key=lambda s: _SEV_RANK.get(s, 5))
        counts = {s: n for s in _SEV_RANK if (n := sum(1 for f in items if f.get("severity") == s))}
        kev = [f["cve"] for f in items if f.get("kev")]
        epss = [f["epss"] for f in items if f.get("epss") is not None]
        out.append({"kind": "cve", "id": f"vulndb:{label}", "severity": sev, "method": method,
                    "title": f"{label}: {len(items)} known CVEs by version match (NVD)"
                             + (f", {len(kev)} known exploited (KEV)" if kev else "")
                             + (" – distro package, backport possible" if method == "version-distro" else ""),
                    "cve": " / ".join(f["cve"] for f in items[:5]), "cve_count": len(items), "by_severity": counts,
                    **({"kev": True, "kev_cves": kev[:10]} if kev else {}),
                    **({"epss": max(epss)} if epss else {})})
    return out


def _findings(d: dict) -> list[dict]:
    out = []
    sp = d.get("supply") or {}
    if sp:
        out += _vulndb_groups([{**f, "method": "supply"} for f in sp.get("cve") or []])
        out += [{"kind": "supply", "id": f.get("id"), "severity": f.get("severity"), "title": f.get("title_en") or f.get("title"),
                 "cve": None} for f in sp.get("findings") or []]
    for kind in ("vuln", "cve", "svc", "disco"):
        fs = d.get(kind) or []
        if kind == "cve":
            out += _vulndb_groups([f for f in fs if f.get("source") == "vulndb"])
            fs = [f for f in fs if f.get("source") != "vulndb"]
        for f in fs:
            out.append({"kind": kind, "id": f.get("id"), "severity": f.get("severity"),
                        "title": f.get("title_en") or f.get("title"), "cve": f.get("cve"),
                        **({"kev": True} if f.get("kev") else {}),
                        **({"epss": f["epss"]} if f.get("epss") is not None else {})})
    return out


def _cdn(d: dict) -> str | None:
    ips = d.get("ips") or []
    cls = [ip_class(ip, d) for ip in ips]
    if ips and all(cls):
        return ", ".join(sorted({f"{c[0]}:{c[1]}" for c in cls}))
    return None


def _row(d: dict) -> dict:
    info = (d.get("ips_info") or [{}])[0] or {}
    return {"host": d["host"], "ips": (d.get("ips") or [])[:3], "asn": info.get("asn"), "org": info.get("org"),
            "alive": bool(d.get("alive")), "scanned": bool(d.get("scanned")),
            "ports": [p.get("port") for p in d.get("ports") or [] if not p.get("silent")],
            "silent_ports": [p.get("port") for p in d.get("ports") or [] if p.get("silent")],
            "findings": len(_findings(d)), "depth": Scope.depth(d), "cdn_cloud": _cdn(d),
            "scope": d.get("scope"), "provenance": d.get("provenance") or []}


async def refresh_scope(ctx: ToolContext) -> dict[str, tuple[str, list[str]]]:
    """A hatókör-döntés újraszámolása az egész leltárra, és mentése a hostokra (`scope`, `provenance`)."""
    hosts = ctx.db.hosts(ctx.scan_id)
    names = [h["host"] for h in hosts if (normalize_target(h["host"]) or ("", ""))[0] == "host"]
    await ctx.scope.load_ns(sorted(ctx.scope.roots) + [registrable(n) for n in names])
    dec = ctx.scope.decide_all(hosts)
    for h in hosts:
        d, prov = dec[h["host"]]
        if h.get("scope") != d or (h.get("provenance") or []) != prov:
            ctx.db.update_host_fields(ctx.scan_id, h["host"], {"scope": d, "provenance": prov})
    return dec


async def _gate(ctx: ToolContext, hosts: list[str], tool: str = "", args: dict | None = None) -> tuple[list[str], list[dict]]:
    """Aktív ellenőrzés előtti kapu: a `passive_only` (lookalike) host kimarad. A bizonyíték nélküli
    (`manual_approval_required`) Krisz döntése szerint fut, de jelölve marad a leltárban és a riportban.
    `tool` megadva: az eszkalációs létra (harness.py) is dönt – a csak közös IP-n alapuló együttes előfordulás passzív."""
    dec = await refresh_scope(ctx)
    ok, skipped = [], []
    for h in hosts:
        d, prov = dec.get(h, (PASSIVE, []))
        if registrable(h) in getattr(ctx, "supply_third", ()) and d != ACTIVE:
            skipped.append({"target": h, "reason": "scope: third-party supply-chain domain (script / CSP target), passive only; "
                                                   "DNS and RDAP are all that is checked"})
            continue
        if d == PASSIVE:
            skipped.append({"target": h, "reason": "scope: passive_only (lookalike domain, not owned by the seeds' organisation); "
                                                   "active checks are not allowed"})
            continue
        why = harness.ladder_reason(tool, args or {}, d, prov, ctx.opts) if tool else ""
        if why:
            skipped.append({"target": h, "reason": why})
        else:
            ok.append(h)
    return ok, skipped


def _pick_hosts(ctx: ToolContext, names: list[str]) -> tuple[list[str], list[dict]]:
    inv = {h["host"] for h in ctx.db.hosts(ctx.scan_id)}
    ok, bad = [], []
    for n in names[:MAX_HOSTS_PER_CALL]:
        n = (n or "").strip().lower().rstrip(".")
        (ok if n in inv else bad).append(n)
    skipped = [{"target": n, "reason": "not in inventory"} for n in bad]
    skipped += [{"target": n, "reason": f"over {MAX_HOSTS_PER_CALL} hosts per call"} for n in names[MAX_HOSTS_PER_CALL:]]
    return ok, skipped


def _parent(ctx: ToolContext, from_host: str) -> tuple[dict | None, str | None]:
    """A szülő host (bővítési mélységhez). Üres = seed (mélység 0 → gyerek 1). Ismeretlen név = hiba."""
    if not from_host:
        return {"ai_depth": 0}, None
    h = ctx.host(from_host.strip().lower().rstrip("."))
    return (h, None) if h else (None, f"from_host '{from_host}' is not in the inventory")


PHASE_DETAIL_CAP = 14000    # a részletes host-sorok karakterkorlátja egy fázis-eredményben (a teljes eredmény < RESULT_CAP)


def _phase_result(ctx: ToolContext, hosts: list[str], skipped: list[dict], extra: dict | None = None) -> dict:
    """Tömör fázis-eredmény: részletes sor csak annak a hostnak, amelynek találata vagy nem-webes nyitott portja van;
    a csak 80/443-at mutató és a port nélküli hostok név szerint, csoportban. Ha a részletes rész még így is nagy,
    a többi csak név szerint jön (`more_detailed`) – nincs nyers levágás, az ügynök host_details-szel kérheti le."""
    inv = {h["host"]: h for h in ctx.db.hosts(ctx.scan_id)}
    detailed, web_only, no_ports, more = [], [], [], []
    size = 0
    for name in hosts:
        h = inv.get(name)
        if not h:
            continue
        row = _row(h)
        finds = _findings(h)
        if finds or set(row["ports"]) - {80, 443} or row["silent_ports"]:
            item = {**row, "finding_list": finds}
            n = len(json.dumps(item, default=str))
            if size + n > PHASE_DETAIL_CAP:
                more.append(name)
                continue
            size += n
            detailed.append(item)
        elif row["ports"]:
            web_only.append(name)
        else:
            no_ports.append(name)
    res = {"hosts": detailed, "web_only_80_443": web_only, "no_open_ports": no_ports, "skipped": skipped}
    if more:
        res["more_detailed"] = more
        res["note"] = (f"{len(more)} more hosts have findings or non-web ports; call host_details for them "
                       "or repeat the check on fewer hosts")
    s = ctx.db.get_scan(ctx.scan_id)
    if s.get("error"):
        res["engine_error"] = s["error"]
    return {**res, **(extra or {})}


# ------------------------------- eszközök -------------------------------
async def _inventory(ctx, a):
    rows = [_row(h) for h in ctx.db.hosts(ctx.scan_id)]
    f = a["filter"]
    if f == "alive":
        rows = [r for r in rows if r["alive"]]
    elif f == "unscanned":
        rows = [r for r in rows if r["alive"] and not r["scanned"]]
    elif f == "findings":
        rows = [r for r in rows if r["findings"]]
    elif f == "cdn_cloud":
        rows = [r for r in rows if r["cdn_cloud"]]
    page = max(0, int(a["page"]))
    return {"total": len(rows), "page": page, "pages": (len(rows) + PAGE - 1) // PAGE,
            "rows": rows[page * PAGE:(page + 1) * PAGE]}


async def _host_details(ctx, a):
    h = ctx.host(a["host"].strip().lower().rstrip("."))
    if not h:
        return {"error": f"host '{a['host']}' is not in the inventory"}
    if len(json.dumps(h, ensure_ascii=False, default=str)) > _DETAIL_CAP:   # nagy rekordnál rövidített portok
        h = {**h, "ports": [{"port": p.get("port"), "name": p.get("name"), "tech": p.get("tech"),
                             "banner": (p.get("banner") or "")[:120],
                             "http": {k: (p.get("http") or {}).get(k) for k in ("status", "title", "server")}}
                            for p in h.get("ports") or []],
             "note": "truncated: raw port records shortened"}
    h["cdn_cloud"] = _cdn(h)
    return h


async def _discover(ctx, a):
    parent, err = _parent(ctx, a["from_host"])
    if err:
        return {"error": err}
    ok, why = ctx.scope.may_expand(parent)
    if not ok:
        return {"error": why}
    doms = []
    for d in a["domains"][:10]:
        n = normalize_target(d)
        if n and n[0] == "host":
            doms.append(n[1])
    if not doms:
        return {"error": "no valid domain"}
    eng = ctx.engine()
    depth = ctx.scope.child_depth(parent)
    before = getattr(eng, "subscriber_skipped", 0)
    eng.last_sources = {}
    new = await eng._discover(doms, {"ai_depth": depth, "found_by": a["from_host"] or "seed"})
    dead = sorted(h for h, i in new.items() if not i.get("ips"))
    out = {"domains": doms, "added": len(new), "new_hosts": sorted(new)[:100], "depth": depth}
    if dead:
        out["unresolved_added"] = len(dead)   # a leltárba „nem élő” hostként kerültek (nem oldódnak fel)
    skipped = getattr(eng, "subscriber_skipped", 0) - before
    if skipped:
        out["subscriber_names_skipped"] = skipped   # ügyfél-PTR nevek (*.pool.<isp>), nem infrastruktúra
    failed = {b: {n: r.get("error") for n, r in rep.items() if r.get("status") != "ok"}
              for b, rep in (getattr(eng, "last_sources", None) or {}).items()}
    failed = {b: f for b, f in failed.items() if f}
    if failed:
        # „nem válaszolt” ≠ „nincs találat”: a hiányzó nevek ilyenkor nem bizonyítják, hogy nincsenek
        out["source_failures"] = failed
        out["source_note"] = ("Some passive sources failed; an empty or short result may be incomplete, not proof "
                              "that no more hosts exist. Consider dns_probe or retry later.")
    return out


async def _dns_probe(ctx, a):
    parent, err = _parent(ctx, a["from_host"])
    if err:
        return {"error": err}
    ok, why = ctx.scope.may_expand(parent)
    if not ok:
        return {"error": why}
    depth = ctx.scope.child_depth(parent)
    out = []
    for d in a["domains"][:5]:
        n = normalize_target(d)
        if not n or n[0] != "host":
            out.append({"domain": d, "error": "invalid domain"})
            continue
        r = await ctx.engine().probe_names(n[1], {"ai_depth": depth, "found_by": a["from_host"] or "seed"})
        out.append({"domain": n[1], **r})
    return {"results": out, "depth": depth}


def posture_view(domain: str, p: dict) -> dict:
    """A tartalmi e-mail/DNS-értékelés (mailposture) az ügynöknek szánt alakban; az alapkör és az eszköz is ezt adja."""
    m = p.get("mail")
    if not m:
        return {"error": "posture analysis failed"}
    items = [{"area": i["id"], "level": i["level"], "finding": i["en"]} for i in m["items"]]
    return {"domain": domain, "mx": p.get("mx", [])[:10], "findings": items, "spf": m["spf"], "dmarc": m["dmarc"],
            "dkim": m["dkim"], "mta_sts": m["mta_sts"], "tls_rpt": m["tls_rpt"],
            "note": "DKIM selectors are guessed from a short list: no selector found does not mean DKIM is absent."}


def posture_domains(ctx) -> set[str]:
    """Azok a regisztrált domainek, amelyekre a posture kérhető: a seedeké, és a leltár active_allowed hostjaié."""
    out = set(ctx.scope.roots)
    for h in ctx.db.hosts(ctx.scan_id):
        if h.get("scope") == ACTIVE and not str(h["host"]).replace(".", "").isdigit():
            out.add(registrable(h["host"]))
    return out


async def _email_posture(ctx, a):
    n = normalize_target(a["domain"])
    if not n or n[0] != "host":
        return {"error": "invalid domain"}
    if registrable(n[1]) not in posture_domains(ctx):
        return {"error": "domain is not under a seed domain's registered domain or an in-scope inventory domain (scope)"}
    cached = (ctx.cov.domains.get(n[1]) or {}).get("posture")   # az alapkör már lekérte: nem kérdezzük újra
    if cached and cached.get("mail"):
        return posture_view(n[1], cached)
    from .. import enrich
    p = await enrich.domain_posture(n[1])
    ctx.cov.set_domain(n[1], posture=p)
    return posture_view(n[1], p)


async def _domain_meta(ctx, a):
    n = normalize_target(a["domain"])
    if not n or n[0] != "host":
        return {"error": "invalid domain"}
    if registrable(n[1]) not in ctx.scope.roots:
        return {"error": "domain is not under a seed domain's registered domain (scope)"}
    from .. import domainmeta
    m = await domainmeta.run(n[1])
    if not m or not m.get("items"):
        return {"error": "domain metadata analysis failed"}
    items = [{"area": i["id"], "level": i["level"], "finding": i["en"]} for i in m["items"]]
    return {"domain": n[1], "findings": items, **{k: m[k] for k in ("security_txt", "registration", "caa", "dane", "saas") if k in m},
            "note": "Facts from public metadata only; SaaS signals say which service is visible, not that anything is vulnerable."}


async def _lookalike(ctx, a):
    n = normalize_target(a["domain"])
    if not n or n[0] != "host":
        return {"error": "invalid domain"}
    res = await ctx.engine().run_lookalike(n[1])
    if not res:
        return {"error": "lookalike scan failed"}
    ctx.scope.lookalikes.update(registrable(r["domain"]) for r in res["registered"]
                                if registrable(r["domain"]) not in ctx.scope.roots)
    return {"domain": res["domain"], "tried": res["tried"], "registered_total": len(res["registered"]),
            "registered": res["registered"][:40]}


async def _ext(ctx, kind, a):
    dom = None
    if a.get("domain"):
        n = normalize_target(a["domain"])
        if not n or n[0] != "host":
            return {"error": "invalid domain"}
        dom = n[1]
    res = await ctx.engine().run_ext(kind, a.get("keywords"), dom)
    if not res or "error" in res:
        return {"error": (res or {}).get("error", "failed")}
    if kind == "cloud":
        return {**res, "found": res["found"][:40]}
    if kind == "code":
        return {**{k: res[k] for k in ("domain", "total_count", "note")}, "hosts_found": res["hosts_found"][:80],
                "sources": res.get("sources"),
                "items": [{k: i.get(k) for k in ("provider", "repo", "path", "own_org", "ownership", "match", "hosts", "secrets")}
                          for i in res["items"][:25]]}
    return {**res, "candidates": res["candidates"][:120]}


async def _mobile(ctx, a):
    n = normalize_target(a["domain"])
    if not n or n[0] != "host":
        return {"error": "invalid domain"}
    own = {registrable(s) for s in ctx.scope.seeds} | set(ctx.scope.roots)
    if registrable(n[1]) not in own:
        return {"error": "domain is not a seed / registered domain of this run (scope)"}
    kws = [str(k)[:40] for k in (a.get("keywords") or [])][:4]
    res = await ctx.engine().run_ext("mobile", kws, n[1])
    if not res or "error" in res:
        return {"error": (res or {}).get("error", "failed")}
    return {**res, "android": res["android"][:30], "ios": res["ios"][:30], "name_matches": res["name_matches"][:15],
            "findings": res["findings"][:30]}


async def _org_ip(ctx, a):
    r = await orgip.discover(a["query"])
    pref = r.get("prefixes") or []
    ctx.scope.add_org_prefixes(p.get("prefix") for p in pref if p.get("prefix"))   # Krisz: a RIPE-prefix aktív
    return {"orgs": (r.get("orgs") or [])[:10], "asns": (r.get("asns") or [])[:20], "prefix_total": len(pref),
            "prefixes": [{k: p.get(k) for k in ("prefix", "netname", "cc", "kind", "source")} for p in pref[:60]],
            "notes": r.get("notes") or []}


async def _add_targets(ctx, a):
    parent, err = _parent(ctx, a["from_host"])
    if err:
        return {"error": err}
    ok, why = ctx.scope.may_expand(parent)
    if not ok:
        return {"error": why}
    hosts, ips, skipped = [], [], []
    for t in a["targets"][:MAX_HOSTS_PER_CALL]:
        if "/" in (t or ""):
            try:
                net = ipaddress.ip_network(t.strip(), strict=False)
            except ValueError:
                skipped.append({"target": t, "reason": "invalid CIDR"})
                continue
            if net.num_addresses > MAX_CIDR_ADDRS:
                skipped.append({"target": t, "reason": f"CIDR larger than {MAX_CIDR_ADDRS} addresses"})
                continue
            ips += [str(x) for x in (net.hosts() if net.num_addresses > 2 else net)]
            continue
        n = normalize_target(t)
        if not n:
            skipped.append({"target": t, "reason": "invalid target"})
        else:
            (ips if n[0] == "ip" else hosts).append(n[1])
    for ip in ips:
        if not _engine.scannable(ip, bool(ctx.opts.get("allow_private"))):
            skipped.append({"target": ip, "reason": "not a public address"})
    ips = [ip for ip in ips if _engine.scannable(ip, bool(ctx.opts.get("allow_private")))]
    depth = ctx.scope.child_depth(parent)
    res = await ctx.engine().add_hosts(hosts, ips, extra={"ai_depth": depth, "found_by": a["from_host"] or "seed"})
    return {"added": res["added"], "skipped": skipped + res["skipped"], "depth": depth}


_PHASE_CHECKS = {"port_scan": ["portscan", "fingerprint", "tls_pq", "cve"], "cve_check": ["cve"],
                 "exposed_tools": ["exposed_tools"], "content_discovery": ["content_discovery"],
                 "supply_chain_map": ["supply_chain"]}


def _cov_phase(ctx: ToolContext, tool: str, hosts: list[str], skipped: list[dict]) -> None:
    """Lefedettségi jelölés egy fázis után (a kihagyottak és az eredmény nélküliek). A nyilvántartás hibája nem
    buktathatja el az eszköz eredményét."""
    try:
        _cov_phase_marks(ctx, tool, hosts, skipped)
    except Exception:  # noqa: BLE001
        pass


def _cov_phase_marks(ctx: ToolContext, tool: str, hosts: list[str], skipped: list[dict]) -> None:
    """Lefedettségi jelölés egy fázis után: a szabály miatt kihagyottak, és amelyiknek a fázis után sincs eredménye."""
    checks = _PHASE_CHECKS[tool]
    for sk in skipped:
        r = sk.get("reason", "")
        if r.startswith("scope") or r.startswith("CDN"):
            ctx.cov.mark_many([sk["target"]], checks if r.startswith("scope") else checks[:3], cov.SKIP_RULE, r)
    err = (ctx.db.get_scan(ctx.scan_id) or {}).get("error") or "no result recorded (phase failed or host not scannable)"
    inv = {h["host"]: h for h in ctx.db.hosts(ctx.scan_id)}
    for name in hosts:
        h = inv.get(name)
        if not h:
            continue
        for c in checks:
            if cov.cell(h, c, {}, {})[0] == cov.PENDING:
                ctx.cov.mark(name, c, cov.ERROR, err)
    ctx.cov.save()


def mark_failed(ctx: ToolContext, tool: str, args: dict, why: str) -> None:
    """Az eszköz hibával / időkorláttal ért véget: a kért hostok érintett ellenőrzései `error`-ként jelölve."""
    if tool not in _PHASE_CHECKS:
        return
    try:                                   # a jelölés hibája nem fedheti el az eredeti hibát
        inv = {h["host"] for h in ctx.db.hosts(ctx.scan_id)}
        for n in args.get("hosts") or []:
            n = (n or "").strip().lower().rstrip(".")
            if n in inv:
                ctx.cov.mark_many([n], _PHASE_CHECKS[tool], cov.ERROR, why)
        ctx.cov.save()
    except Exception:  # noqa: BLE001
        pass


async def _port_scan(ctx, a):
    if a["profile"] == "full" and not ctx.opts.get("allow_full"):
        return {"error": "profile 'full' is disabled for this run (it can take hours per filtered host); "
                         "use 'common'"}
    hosts, skipped = _pick_hosts(ctx, a["hosts"])
    hosts, gated = await _gate(ctx, hosts, "port_scan", a)
    skipped += gated
    if a["profile"] == "full" and len(hosts) > MAX_FULL_SCAN_HOSTS:
        skipped += [{"target": h, "reason": f"profile 'full' is limited to {MAX_FULL_SCAN_HOSTS} hosts"}
                    for h in hosts[MAX_FULL_SCAN_HOSTS:]]
        hosts = hosts[:MAX_FULL_SCAN_HOSTS]
    await ctx.engine(ports=a["profile"]).run_active(hosts=hosts, ip_allowed=may_portscan)
    # A verzió-alapú CVE-ellenőrzés olcsó (GET + a friss bannerek) → minden kiválasztott hoston kötelezően
    # lefut, nem az ügynök válogat (különben ugyanazon a szerveren egyes hostok kimaradnak).
    await ctx.engine().run_cve(hosts=hosts)
    _cov_phase(ctx, "port_scan", hosts, skipped)
    res = _phase_result(ctx, hosts, skipped)
    # CDN/felhő-IP: nem volt portszken, csak a 443/80 a host nevére (az edge más ügyfeleké is)
    edge = [h for h in hosts if _cdn(ctx.host(h) or {})]
    if edge:
        res["edge_only"] = {"hosts": edge[:40], "n": len(edge),
                            "note": "CDN / large cloud IP: no port scan, only web ports 443/80 checked by host name "
                                    "(TLS, PQ, fingerprint and CVE ran on those)"}
    return res


async def _cve(ctx, a):
    hosts, skipped = _pick_hosts(ctx, a["hosts"])
    hosts, gated = await _gate(ctx, hosts, "cve_check", a)
    skipped += gated
    await ctx.engine().run_cve(hosts=hosts)
    _cov_phase(ctx, "cve_check", hosts, skipped)
    return _phase_result(ctx, hosts, skipped)


async def _svc(ctx, a):
    hosts, skipped = _pick_hosts(ctx, a["hosts"])
    hosts, gated = await _gate(ctx, hosts, "exposed_tools", a)
    skipped += gated
    await ctx.engine().run_svc(hosts=hosts)
    _cov_phase(ctx, "exposed_tools", hosts, skipped)
    return _phase_result(ctx, hosts, skipped)


async def _disco(ctx, a):
    hosts, skipped = _pick_hosts(ctx, a["hosts"])
    hosts, gated = await _gate(ctx, hosts, "content_discovery", a)
    skipped += gated
    await ctx.engine().run_disco(hosts=hosts)
    _cov_phase(ctx, "content_discovery", hosts, skipped)
    return _phase_result(ctx, hosts, skipped)


async def _coverage(ctx, a):
    m = ctx.cov.live(ctx.db.hosts(ctx.scan_id))
    out = {"checks": m["checks"], "n_hosts": m["n_hosts"], "totals": m["totals"]}
    if m.get("domain_checks"):
        out["domain_checks"] = m["domain_checks"]      # seed-domainenként: domain_meta, related, code, buckets, apps, lookalike
    if a["filter"] == "gaps":
        g = cov.gaps(m, 100)
        out["hosts_with_gaps"] = g
        out["note"] = ("pending = not run yet; skipped_rule = scope / CDN policy (do not retry); error = the check "
                       "failed (retry on fewer hosts or explain); n_a cells are not listed")
    elif a["filter"] == "all":
        page = max(0, int(a["page"]))
        out.update({"page": page, "pages": (len(m["rows"]) + PAGE - 1) // PAGE,
                    "rows": m["rows"][page * PAGE:(page + 1) * PAGE]})
    return out


PROV_TEXT = {
    "seed": "the host is a seed of this run",
    "seed_domain": "the name is under a seed's registered domain",
    "ct_san": "it appears in a TLS certificate that also names a seed domain",
    "shared_ns": "its domain uses the organisation's own (non-shared) name servers",
    "previous_run": "it was in an earlier AI Recon run of the same seeds",
    "classic_scan": "it was in an earlier classic scan of the same seed",
    "import": "it comes from an operator-supplied list (import / external monitoring)",
    "shared_ip": "it shares a non-CDN IP with a host that is in scope",
    "org_prefix": "its IP is in a registry prefix of the organisation (org_ip_lookup)",
    "lookalike": "it is a lookalike / typosquat domain owned by someone else",
    "lead": "an agent lead without ownership evidence",
}
DECISION_TEXT = {
    ACTIVE: "Active checks are allowed.",
    APPROVAL: "No ownership evidence: active checks still run (operator decision) but the host is flagged for human "
              "review. Say so when you report it.",
    PASSIVE: "Third-party domain: active checks (port scan, CVE, tools, content discovery) are refused; passive only.",
}


async def _scope_decision(ctx, a):
    dec = await refresh_scope(ctx)
    inv = {h["host"]: h for h in ctx.db.hosts(ctx.scan_id)}
    out = []
    for t in a["targets"][:MAX_HOSTS_PER_CALL]:
        n = normalize_target(t)
        if not n:
            out.append({"target": t, "error": "invalid target"})
            continue
        name = n[1]
        h = inv.get(name)
        if h:
            d, prov = dec[name]
        else:       # nincs a leltárban: mi lenne a döntés, ha felvennénk (szülő és IP nélkül, csak név alapján)
            d, prov = ctx.scope.decide_all([{"host": name, "ips": [], "found_by": ""}])[name]
        item = {"target": name, "in_inventory": bool(h), "decision": d, "provenance": prov,
                "explanation": [PROV_TEXT.get(p.split(":")[0], p) + (f" ({p.split(':', 1)[1]})" if p.startswith("lead:") else "")
                                for p in prov] or ["no ownership evidence found"],
                "decision_note": DECISION_TEXT[d], "active_checks_allowed": d != PASSIVE,
                "needs_human_review": d == APPROVAL}
        if h:
            c = _cdn(h)
            item.update({"found_by": h.get("found_by"), "depth": Scope.depth(h),
                         "may_expand_from_here": ctx.scope.may_expand(h)[0],
                         "port_scan": "refused by policy: CDN/cloud IPs (" + c + ")" if c else "allowed"})
        else:
            item["note"] = "not in the inventory: this is what the decision would be if it were added"
        out.append(item)
    return {"results": out, "max_depth": ctx.scope.max_depth, "seed_domains": sorted(ctx.scope.roots)}


_VERDICT_RANK = ["classical", "classical_negotiated", "unknown", "pq_supported", "hybrid"]   # a legrosszabb elöl


def _pq_ports(h: dict) -> list[dict]:
    pq = h.get("pq") or {}
    out = []
    for e in ([pq] if pq else []) + list(pq.get("others") or []):
        cert = e.get("cert") or {}
        kex = e.get("kex") or {}
        item = {"port": e.get("port"), "proto": e.get("proto") or (f"starttls-{e['starttls']}" if e.get("starttls") else "tls"),
                "verdict": e.get("verdict"), "browser": e.get("browser"),
                "kex": {k: kex.get(k) for k in ("group", "status", "tls", "pq_supported")},
                "auth": e.get("auth"), "advice": e.get("advice") or []}
        scal = {k: v for k, v in cert.items() if isinstance(v, (str, int, float, bool)) or v is None}
        if scal:
            item["cert"] = dict(list(scal.items())[:12])
        if e.get("ssh"):
            item["ssh"] = {k: e["ssh"].get(k) for k in ("pq_kex", "pq_first", "banner")}
        if e.get("note"):
            item["note"] = e["note"]
        out.append(item)
    return out


def _tls_attach(row: dict, h: dict) -> None:
    """6b: a mért TLS-posture (protokollok, cipherek, tanúsítvány, HSTS, OCSP, újrahasznosítás) a sorhoz."""
    from .. import tlsposture
    tl = tlsposture.tls_ports(h)
    if tl:
        row["tls"] = [tlsposture.compact(x) for x in tl]


async def _tls_posture(ctx, a):
    hosts, skipped = _pick_hosts(ctx, a["hosts"])
    inv = {h["host"]: h for h in ctx.db.hosts(ctx.scan_id)}
    rows, counts = [], {}
    for name in hosts:
        h = inv[name]
        ports = _pq_ports(h)
        if not ports:
            state, why = cov.cell(h, "tls_pq", ctx.cov.marks, ctx.cov.domains)
            row = {"host": name, "measured": False, "state": state,
                   "reason": why or ("not port-scanned yet: run port_scan" if state == cov.PENDING else state)}
            _tls_attach(row, h)
            rows.append(row)
            continue
        vs = [p["verdict"] for p in ports if p.get("verdict")]
        worst = next((v for v in _VERDICT_RANK if v in vs), "unknown")
        counts[worst] = counts.get(worst, 0) + 1
        row = {"host": name, "measured": True, "worst_verdict": worst,
               "weak_auth": any(p.get("auth") == "weak" for p in ports), "ports": ports}
        _tls_attach(row, h)
        rows.append(row)
    return {"hosts": rows, "worst_verdict_counts": counts, "skipped": skipped}


async def _takeover(ctx, a):
    hosts, skipped = _pick_hosts(ctx, a["hosts"])
    hosts, gated = await _gate(ctx, hosts)
    skipped += gated
    res = await ctx.engine().verify_takeover(hosts)
    doms = sorted({registrable(h) for h in hosts})[:5]
    deleg = []
    for dom in doms:
        for r in await takeover.delegation_check(dom):
            deleg.append({"domain": dom, **r})
    return {"hosts": res, "delegation": deleg, "skipped": skipped}


async def _edge(ctx, a):
    n = normalize_target(a["domain"])
    if not n or n[0] != "host":
        return {"error": "invalid domain"}
    await refresh_scope(ctx)          # a jelöltek `scope` mezője friss legyen; ez a hatókört nem bővíti
    res = edge.analyze(ctx.db.hosts(ctx.scan_id), n[1])
    return {**res, "hosts": res["hosts"][:60], "origin_candidates": res["origin_candidates"][:30]}


async def _routing(ctx, a):
    only = set(a.get("hosts") or [])
    inv = [h for h in ctx.db.hosts(ctx.scan_id) if not only or h["host"] in only]
    res = await routing.analyze(inv)
    return {**res, "prefixes": res["prefixes"][:60], "findings": res["findings"][:40]}


async def _supply(ctx, a):
    hosts, skipped = _pick_hosts(ctx, a["hosts"])
    hosts, gated = await _gate(ctx, hosts, "supply_chain_map", a)
    skipped += gated
    res = await ctx.engine().supply_chain(hosts)
    own = {registrable(s) for s in ctx.scope.seeds} | set(ctx.scope.roots)
    ctx.supply_third |= {t["reg"] for t in res.get("third_parties", []) if t["reg"] not in own}
    ctx.supply_third |= {u["reg"] for u in res.get("unowned", []) if u["reg"] not in own}
    _cov_phase(ctx, "supply_chain_map", hosts, skipped)
    return {**res, "hosts": res["hosts"][:40], "third_parties": res["third_parties"][:30], "libs": res["libs"][:30],
            "skipped": skipped,
            "note": res["note"] + " Third-party domains are passive-only for the rest of this run."}


async def _api(ctx, a):
    hosts, skipped = _pick_hosts(ctx, a["hosts"])
    hosts, gated = await _gate(ctx, hosts)
    res = await ctx.engine().api_inventory(hosts)
    return {**res, "hosts": res["hosts"][:40], "skipped": skipped + gated}


def _merge_ext(ctx, kind: str, res: dict) -> None:
    """Az AI-eszköz több hívásának eredménye egy `scans.ext[kind]` rekordba gyűlik (a riport onnan olvassa)."""
    old = (((ctx.db.get_scan(ctx.scan_id) or {}).get("ext") or {}).get(kind) or {}).get("result") or {}
    for k in ("domains", "resolvers", "ips", "findings", "log", "skipped"):
        if k in res or k in old:
            res[k] = (old.get(k) or []) + (res.get(k) or [])
    res["probes"] = len(res.get("log") or [])
    ctx.db.set_ext(ctx.scan_id, kind, {"status": "done", "finished": int(__import__("time").time()), "result": res})


async def _active_gate(ctx, names: list[str], tool: str) -> tuple[list[str], list[str], list[dict]]:
    """Opt-in + szigorú kapu a jogilag érzékeny próbákhoz: csak `active_allowed` host mehet (a bizonyíték nélküli
    `manual_approval_required` NEM, ellentétben a sima aktív eszközökkel). -> (engedett, az összes ACTIVE host, kihagyottak)."""
    dec = await refresh_scope(ctx)
    active = [h for h, (d, _p) in dec.items() if d == ACTIVE]
    ok, skipped = [], []
    for h in names:
        d = dec.get(h, (PASSIVE, []))[0]
        if d == ACTIVE:
            ok.append(h)
        else:
            skipped.append({"target": h, "reason": f"scope: {d} - {tool} is a legally sensitive probe and needs active_allowed (confirmed ownership)"})
    return ok, active, skipped


_OPTIN_OFF = {"error": "not enabled for this run: the operator did not opt in to active DNS / UDP probes (written authorization). "
                       "Do not retry; note it as not covered."}


async def _dns_active(ctx, a):
    if not ctx.opts.get("dns_udp_probes"):
        return dict(_OPTIN_OFF)
    names, skipped = _pick_hosts(ctx, a["domains"][:5])
    ok, active, gated = await _active_gate(ctx, names, "dns_active_checks")
    skipped += gated
    doms = [h for h in ok if registrable(h) == h]
    skipped += [{"target": h, "reason": "not a registered (apex) domain"} for h in ok if h not in doms]
    if not doms:
        return {"domains": [], "skipped": skipped, "note": "nothing probed"}
    res = await ctx.engine().dns_active(domains=doms, hosts=active)
    res["skipped"] = res.get("skipped", []) + skipped
    _merge_ext(ctx, "dnsactive", res)
    return {**res, "log": res["log"][:30]}


async def _udp(ctx, a):
    if not ctx.opts.get("dns_udp_probes"):
        return dict(_OPTIN_OFF)
    names, skipped = _pick_hosts(ctx, a["hosts"])
    ok, _active, gated = await _active_gate(ctx, names, "udp_probes")
    skipped += gated
    if not ok:
        return {"ips": [], "skipped": skipped, "note": "nothing probed"}
    res = await ctx.engine().udp_probe(hosts=ok)
    res["skipped"] = skipped
    _merge_ext(ctx, "udp", res)
    return {**res, "log": res["log"][:30]}


_HANDLERS = {"inventory": _inventory, "host_details": _host_details, "discover_subdomains": _discover,
             "dns_probe": _dns_probe, "dns_email_posture": _email_posture, "domain_meta": _domain_meta, "lookalike_domains": _lookalike, "org_ip_lookup": _org_ip,
             "cloud_buckets": lambda c, a: _ext(c, "cloud", a), "code_search": lambda c, a: _ext(c, "code", a),
             "related_domains": lambda c, a: _ext(c, "related", a), "add_targets": _add_targets, "port_scan": _port_scan,
             "cve_check": _cve, "exposed_tools": _svc, "content_discovery": _disco,
             "coverage_matrix": _coverage, "scope_decision": _scope_decision, "tls_posture": _tls_posture,
             "takeover_verify": _takeover, "waf_cdn_origin": _edge, "api_inventory": _api, "supply_chain_map": _supply,
             "mobile_app_inventory": _mobile, "routing_posture": _routing,
             "dns_active_checks": _dns_active, "udp_probes": _udp}


async def run_tool(ctx: ToolContext, name: str, args: dict) -> dict:
    """Egy eszközhívás végrehajtása. Soha nem dob kifelé (a Cancelled kivételével): hiba → {"error"}."""
    h = _HANDLERS.get(name)
    if not h:
        return {"error": f"unknown tool '{name}'"}
    spec = next(t for t in TOOLS if t["name"] == name)["input_schema"]
    args = dict(args or {})
    missing = [k for k in spec["required"] if k not in args]
    if missing:
        return {"error": f"missing arguments: {', '.join(missing)}"}
    # A recon-eszközök nem „strict” sémájúak (sok strict eszköz túl nagy nyelvtant ad az API-nak), ezért itt igazítjuk:
    # lista helyett kapott szöveg → egyelemű lista, szám helyett szöveg → szám, ismeretlen enum → hiba.
    for k, sch in spec["properties"].items():
        v = args.get(k)
        if sch.get("type") == "array" and isinstance(v, str):
            args[k] = [x for x in re.split(r"[\s,;]+", v) if x]
        elif sch.get("type") == "integer" and not isinstance(v, int):
            try:
                args[k] = int(v)
            except (TypeError, ValueError):
                return {"error": f"argument {k} must be an integer"}
        elif sch.get("type") == "string" and not isinstance(v, str):
            args[k] = "" if v is None else str(v)
        if "enum" in sch and args[k] not in sch["enum"]:
            return {"error": f"argument {k} must be one of {', '.join(sch['enum'])}"}
    try:
        return await h(ctx, args)
    except _engine.Cancelled:
        raise
    except Exception as e:  # noqa: BLE001
        msg = f"{e.__class__.__name__}: {e}"[:300]
        mark_failed(ctx, name, args, msg)
        return {"error": msg}
