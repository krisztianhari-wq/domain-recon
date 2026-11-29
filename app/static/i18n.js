// domain-recon – felületi szövegek: magyar, angol. Csak saját, statikus szövegek.
"use strict";
const I18N = {
  hu: {
    locale: "hu-HU", title: "domain-recon · sadrobot",
    eyebrow: "Domain-feltérképezés · külső nézőpont",
    h1: "Domain-recon",
    lead: "Írj be egy domaint, IP-t vagy IP-tartományt (CIDR / a-b). Domainnél a passzív fázis felsorolja az aldoméneket és feltérképezi a DNS-t/ASN-t; IP-tartománynál a címeket leltározza (PTR + ASN). Az aktív fázist (portscan, ujjlenyomat) külön kell indítani.",
    authz: "Csak olyan célpontot vizsgálj, amelyhez van engedélyed. Az aktív fázis (portscan stb.) a célponton látható művelet.",
    ph_domain: "pl. example.com, 203.0.113.0/24 vagy 203.0.113.1-50",
    go: "Passzív feltérképezés", newscan: "Új vizsgálat", cancel: "Megszakítás",
    org_title: "Cég → IP-tartományok (RIR/BGP)", org_help: "Nyilvános forrásokból (RIPE/ARIN/PeeringDB/BGP). A legteljesebb lefedettséghez add meg EGYÜTT a cég nevét ÉS a fő domaint (vesszővel) — az infrastruktúra gyakran külön cég/ASN alatt van (pl. Yettel → CETIN / AS8448). ASN-t (AS…) is írhatsz. Nem kihasználás; a WHOIS elavulhat, ellenőrizd a netname/ország mezőt.", org_ph: "pl. Yettel Hungary, yettel.hu  ·  vagy AS213155", org_go: "Keresés",
    org_loading: "Keresés a RIR/BGP forrásokban…", org_err: "Hiba a lekérdezésben.", org_none: "Nem találtam IP-tartományt. Próbálj ASN-t (AS…) vagy másik cégnevet.",
    org_orgs: "Szervezetek", org_prefixes: "IP-tartományok", org_all: "Mind ki/be", org_scan: "Kiválasztottak → IP-leltár", org_pick: "Jelölj ki legalább egy tartományt.",
    org_caveat: "A jelleg (fix/dinamikus/szülő) a RIPE netname/státusz alapján becsült registry-jelzés — NEM bizonyítja, hogy az IP mobil, lakossági, üzleti vagy CGNAT mögötti. A port-/szolgáltatás-szkennelést a fix/kiosztott tartományokra érdemes fókuszálni.",
    org_ratio: "Kiválasztva: {sel} IP · szkennelhető: {scan} (felső korlát {cap}/vizsgálat).", org_many: "sok",
    org_f_all: "Mind", org_f_fixed: "Fix", org_f_dyn: "Dinamikus", org_f_parent: "Szülő",
    ok_fixed: "fix", ok_dynamic: "dinamikus", ok_alloc: "szülő", ok_agg: "aggregált", ok_assigned: "kiosztott",
    import_btn: "Domain/IP betöltés (XLS/CSV)", import_loading: "Fájl beolvasása…",
    import_ready: "{what} betöltve ({f}) — indítsd a leltárt (utána CVE / aktív / teljes passzív domainenként).",
    import_dom: "{n} domain", import_ip: "{n} IP",
    import_none: "Nem találtam domaint vagy publikus IP-t a fájlban.",
    import_err: "Nem olvasható fájl — XLSX vagy CSV kell.", import_trunc: "(a felső korlát miatt csak az első néhány száz)",
    d_fullscan: "Teljes passzív",
    phase_passive: "passzív", phase_active: "aktív",
    kind_domain: "Domain", kind_hostlist: "Domain-lista", kind_ip: "IP-tartomány",
    st_queued: "sorban", st_running: "fut", st_done: "kész", st_error: "hiba", st_canceled: "megszakítva", st_none: "—",
    stage_enumerate: "aldomének (több forrás)", stage_resolve: "DNS-feloldás", stage_enrich: "ASN/PTR gazdagítás",
    stage_posture: "DNS-posture", stage_done: "kész", stage_queued: "indítás",
    stage_scan: "portscan", stage_brute: "DNS-brute",
    m_hosts: "Host", m_live: "Élő", m_takeover: "Takeover?", m_ports: "Nyitott port", m_exposed: "Kitett",
    // posture
    posture_title: "DNS / e-mail posture", p_spf: "SPF", p_dmarc: "DMARC", p_dkim: "DKIM", p_caa: "CAA",
    p_mta_sts: "MTA-STS", p_tls_rpt: "TLS-RPT", p_bimi: "BIMI", p_dnssec: "DNSSEC",
    kev_tip: "CISA KEV: ténylegesen kihasznált sebezhetőség", epss_tip: "FIRST EPSS: a kihasználás valószínűsége 30 napon belül",
    lk_title: "Megtévesztő domainek", lk_help: "Elírás-, betűcsere- és TLD-változatok (pl. adathalászathoz regisztrált domainek). Csak DNS-lekérdezés, a talált oldalakat nem nyitjuk meg.",
    ext_title: "Bővített felderítés", ext_help: "Kapcsolódó domainek (közös névszerver, tanúsítvány), nyilvános kód a GitHubon (hostnevek, maszkolt titok-minták) és a szervezet nevét viselő felhő-tárhelyek. Csak olvasás; tartalmat nem töltünk le, kulcsot nem próbálunk ki.",
    ext_related: "Kapcsolódó domainek", ext_code: "Nyilvános kód (GitHub)", ext_cloud: "Felhő-tárhelyek", ext_running: "Fut…",
    ext_kw_ph: "cégnév, termék (opcionális)", ext_ns: "Saját névszerver: {0}", ext_hosts: "Hostnevek a kódban", ext_path: "Fájl",
    ext_secrets: "Titok-minta (maszkolt)", ext_provider: "Szolgáltató", ext_name: "Név", ext_state: "Állapot", ext_listable: "nyilvánosan listázható",
    lk_go: "Megtévesztő domainek keresése", lk_running: "Keresés…", lk_kind: "Fajta", lk_sum: "{0} regisztrált változat {1} jelöltből ({2}).",
    p_mx: "MX", p_ns: "NS", p_wildcard: "Wildcard DNS", p_present: "van", p_missing: "hiányzik", p_none: "nincs",
    wildcard_warn: "Wildcard DNS aktív ({0}) — a „*.” bármire feloldhat; az ilyen hostok jelölve.",
    // aktív panel
    active_title: "Aktív vizsgálat", active_help: "A felderített hostok megérintése: portscan, HTTP/TLS + technológia-ujjlenyomat, takeover-megerősítés.",
    active_go: "Aktív vizsgálat indítása", active_hint: "A passzív felderítés alig talált hostot — a domain feltehetően wildcard-tanúsítványt használ vagy nincs apex-rekordja. Kapcsold be a DNS-brute-ot (előre bepipálva), hogy a gyakori aldomének (pl. app, api) is előkerüljenek.", active_running: "Aktív vizsgálat fut…", active_done: "Aktív vizsgálat kész",
    o_ports: "Portok", o_intensity: "Intenzitás", o_extra: "Egyéb",
    p_service: "Szolgáltatás", p_common: "Gyakori (~1100)", p_full: "Teljes (1–65535)", p_custom: "Egyedi",
    ph_custom: "22,80,443,8000-8100",
    i_polite: "Kíméletes", i_normal: "Normál", i_aggressive: "Agresszív",
    x_brute: "DNS-brute (prefix-szótár)", x_private: "Privát IP is",
    // lista
    f_all: "Mind", f_live: "Élő", f_exposed: "Kitett", f_cve: "CVE", f_svc: "Eszközök", f_takeover: "Takeover", f_sub: "Aldomén", f_dead: "Nem élő",
    sub_tag: "aldomén",
    filter_ph: "Szűrés hostnévre / IP-re / ASN-re / szolgáltatásra…",
    col_graph: "Gráf", col_md: "Jelentés", col_xlsx: "XLSX", col_export_json: "JSON", col_export_csv: "CSV",
    none: "Nincs találat.", no_hosts: "Nincs host.",
    d_ips: "IP-címek", d_cname: "CNAME", d_source: "Forrás", d_ports: "Nyitott portok", d_sans: "TLS SAN (új nevek)",
    d_tech: "Technológia", d_exposed: "Kitett szolgáltatás", d_takeover: "Lehetséges takeover", d_vuln: "Kitettség / sebezhetőség", d_pq: "Kvantum-reziliencia (TLS)", m_pq: "PQ kulcscsere", d_cve: "Ismert sebezhetőség (CVE)", d_cve_ver: "Ismert CVE — verzió alapján", d_cve_fp: "Ismert CVE — ujjlenyomat alapján", m_cve: "CVE-találat", d_svc: "Kitett eszköz", m_svc: "Kitett eszköz",
    cve_title: "Ismert sebezhetőségek (CVE)", cve_help: "Az élő hostok fejlécéből termék+verzió → ismert kritikus CVE (verzió alapján, nem kihasználás).", cve_go: "CVE-vizsgálat indítása", cve_running: "CVE-vizsgálat fut…", cve_done: "CVE-vizsgálat kész", cve_scanning: "CVE / verzió-ellenőrzés",
    cve_info_sum: "Mit néz a vizsgálat?", cve_info_a: "A) Verzió alapján (Server / X-Powered-By fejléc):", cve_info_b: "B) Ujjlenyomat alapján (kíméletes GET):",
    svc_title: "Kitett eszközök (AI / low-code / monitoring)", svc_help: "Az élő hostokon kíméletes GET-ekkel: Flowise, Langflow, n8n, Open WebUI, Ollama, Grafana, Cacti… → termék + verzió + auth-állapot + ismert sebezhető verzió (nem kihasználás).", svc_go: "Kitett-eszköz felderítés indítása", svc_running: "Eszköz-felderítés fut…", svc_done: "Eszköz-felderítés kész", svc_scanning: "Eszköz-ujjlenyomat / verzió",
    seo_title: "SEO / AI-láthatóság", seo_help: "Csak a kiválasztott webhelyeken: indexelhetőség, átirányítás, canonical, meta, hreflang, strukturált adat, tartalom JS nélkül, robots/sitemap/llms.txt, AI-crawlerek hozzáférése. Az alapértelmezés a domain fő webhelye.",
    seo_go: "SEO-audit indítása", seo_running: "SEO-audit fut…", seo_done: "Kész", seo_scanning: "SEO-audit",
    seo_quick: "Gyors átfutás a többi jelöltre (főoldal: státusz, cím, noindex, szöveg JS nélkül)", seo_url_ph: "kézi URL (a leltár vagy a domain hostja)", seo_add: "Hozzáadás", seo_manual: "kézi",
    seo_excl_sum: "Kizárt hostok", seo_cands: "Jelöltek (pipa = teljes audit)", seo_nocands: "Nincs webhely-jelölt a leltárban; adj meg kézzel egy URL-t.",
    seo_score: "pont", seo_members: "összevonva", seo_full: "Teljes audit", seo_quick_res: "Gyors átfutás", seo_none_sel: "Válassz legalább egy webhelyet.",
    seo_too_many: "Túl sok kiválasztás", seo_findings: "Találatok", seo_nofind: "Nincs találat.", seo_bots: "AI- és keresőbotok", seo_req: "kérés",
    seo_words: "szó JS nélkül", seo_cat_access: "Elérés", seo_cat_redirect: "Átirányítás", seo_cat_canonical: "Canonical", seo_cat_meta: "Meta",
    seo_cat_content: "Tartalom", seo_cat_schema: "Strukt. adat", seo_cat_i18n: "Nyelvek", seo_cat_images: "Képek", seo_cat_ai: "AI",
    seo_robots_ok: "robots: engedve", seo_robots_no: "robots: tiltva", seo_v_ok: "ok", seo_v_likely_blocked: "valószínű blokk", seo_v_challenge: "challenge-oldal",
    seo_v_pay_per_crawl: "402 fizetős", seo_v_error: "hiba", seo_p_training: "tanítás", seo_p_search: "keresés", seo_p_user: "élő lekérés",
    seo_notmeasured: "Kívülről nem mérhető: indexelt oldalak, helyezések/CTR (Search Console), backlinkek, Google Business Profile, valódi AI-idézettség, tényleges botforgalom.",
    svc_info_sum: "Mit néz a vizsgálat?", svc_info_ai: "AI / low-code:", svc_info_mon: "Monitoring:",
    svc_info_ollama: "Ollama API — verzió, nyílt /api/tags (auth nélkül), Probllama RCE (CVE-2024-37032)", svc_info_openwebui: "Open WebUI — verzió, nyitott regisztráció / kikapcsolt auth", svc_info_flowise: "Flowise — verzió, auth nélküli felület, auth-bypass (CVE-2024-31621)", svc_info_langflow: "Langflow — verzió, unauth RCE (CVE-2025-3248)", svc_info_n8n: "n8n — verzió, beállítatlan (nyitott owner-regisztráció)",
    svc_info_grafana: "Grafana — verzió, path traversal (CVE-2021-43798)", svc_info_cacti: "Cacti — verzió, ismert RCE (< 1.2.27)", svc_info_other: "Zabbix, Netdata, Prometheus, Portainer — elérhetőség + verzió",
    cve_info_php2shell: "PHP php2shell RCE — CVE-2026-109618 / CVE-2026-109619", cve_info_phpcgi: "PHP-CGI argumentuminjekció (RCE) — CVE-2024-4577 (Windows+CGI)", cve_info_apache_pt: "Apache path traversal → RCE — CVE-2021-41773 / CVE-2021-42013 (2.4.49/2.4.50)", cve_info_apache_proxy: "Apache mod_proxy SSRF — CVE-2021-40438 (≤2.4.48)", cve_info_conf_ognl: "Confluence OGNL-injekció (RCE) — CVE-2022-26134", cve_info_conf_bypass: "Confluence jogosultság-megkerülés — CVE-2023-22515", cve_info_atlassian_fileread: "Confluence/Jira tetszőleges fájlolvasás (hitelesítés nélkül) — CVE-2026-21589", cve_info_wp2shell: "WordPress wp2shell RCE (hitelesítés nélkül) — CVE-2026-63030 / CVE-2026-60137", cve_info_owncloud: "ownCloud WebDAV hitelesítés-megkerülés — CVE-2023-49105", cve_info_sharepoint: "SharePoint hitelesítés nélküli jogosultság-emelés — CVE-2026-56164",
    sub_title: "Aldomén-felderítés", sub_help: "A betöltött domainekre CT-alapú aldomén-felderítés; az új hostok a leltárhoz adódnak (passzív).",
    sub_go: "Aldomén-felderítés indítása", sub_running: "Aldomén-felderítés fut…", sub_done: "Aldomén-felderítés kész",
    sub_enumerating: "Domainek feldolgozása (CT)", sub_resolving: "Aldomének feloldása",
    scanpick_title: "Vizsgálatok", scanpick_help: "Indítsd mindet egyszerre, vagy lentebb válassz egyenként. A SEO külön fut, nem része a „Mindet”-nek.",
    all_go: "Mindet (SEO nélkül)", all_running: "Vizsgálatok futnak…",
    t_port: "Port", t_svc: "Szolgáltatás", t_detail: "Részlet", t_rtt: "RTT",
    p_silent: "nem válaszol – nem megerősített (lehet tűzfal, a gépen futó védelem vagy köztes eszköz)",
    live_yes: "élő", live_no: "nem élő", exposed: "kitett", wild: "wildcard", confirmed: "megerősítve", suspected: "gyanús",
    hist_title: "Korábbi vizsgálatok", hist_empty: "Még nincs vizsgálat.",
    confirm_del: "Törlöd ezt a vizsgálatot?",
    err_start: "A vizsgálat indítása nem sikerült.", err_load: "Nem elérhető.",
    footer_a: "sadrobot · domain-recon", footer_b: "Csak engedélyezett célpontra",
  },
  en: {
    locale: "en-GB", title: "domain-recon · sadrobot",
    eyebrow: "Domain reconnaissance · external viewpoint",
    h1: "Domain-recon",
    lead: "Enter a domain, IP or IP range (CIDR / a-b). For a domain the passive phase enumerates subdomains and maps DNS/ASN; for an IP range it inventories the addresses (PTR + ASN). The active phase (port scan, fingerprinting) is started separately.",
    authz: "Only scan targets you are authorised to. The active phase (port scan etc.) is visible on the target.",
    ph_domain: "e.g. example.com, 203.0.113.0/24 or 203.0.113.1-50",
    go: "Passive scan", newscan: "New scan", cancel: "Cancel",
    org_title: "Company → IP ranges (RIR/BGP)", org_help: "From public sources (RIPE/ARIN/PeeringDB/BGP). For the fullest coverage enter the company name AND the main domain together (comma-separated) — infrastructure is often under a separate company/ASN (e.g. Yettel → CETIN / AS8448). You can also pass an ASN (AS…). Not exploitation; WHOIS can be stale, verify netname/country.", org_ph: "e.g. Yettel Hungary, yettel.hu  ·  or AS213155", org_go: "Search",
    org_loading: "Searching RIR/BGP sources…", org_err: "Lookup failed.", org_none: "No IP ranges found. Try an ASN (AS…) or another company name.",
    org_orgs: "Organisations", org_prefixes: "IP ranges", org_all: "Toggle all", org_scan: "Selected → IP inventory", org_pick: "Select at least one range.",
    org_caveat: "The kind (fixed/dynamic/parent) is a registry hint derived from the RIPE netname/status — it does NOT prove the IP is mobile, residential, business or behind CGNAT. Focus port/service scanning on fixed/assigned ranges.",
    org_ratio: "Selected: {sel} IPs · scannable: {scan} (cap {cap}/scan).", org_many: "many",
    org_f_all: "All", org_f_fixed: "Fixed", org_f_dyn: "Dynamic", org_f_parent: "Parent",
    ok_fixed: "fixed", ok_dynamic: "dynamic", ok_alloc: "parent", ok_agg: "aggregate", ok_assigned: "assigned",
    import_btn: "Load domains/IPs (XLS/CSV)", import_loading: "Reading file…",
    import_ready: "{what} loaded ({f}) — start the inventory (then CVE / active / full passive per domain).",
    import_dom: "{n} domains", import_ip: "{n} IPs",
    import_none: "No domains or public IPs found in the file.",
    import_err: "Unreadable file — XLSX or CSV required.", import_trunc: "(capped to the first few hundred)",
    d_fullscan: "Full passive",
    phase_passive: "passive", phase_active: "active",
    kind_domain: "Domain", kind_hostlist: "Domain list", kind_ip: "IP range",
    st_queued: "queued", st_running: "running", st_done: "done", st_error: "error", st_canceled: "canceled", st_none: "—",
    stage_enumerate: "subdomains (multi-source)", stage_resolve: "DNS resolution", stage_enrich: "ASN/PTR enrichment",
    stage_posture: "DNS posture", stage_done: "done", stage_queued: "starting",
    stage_scan: "port scan", stage_brute: "DNS brute",
    m_hosts: "Hosts", m_live: "Live", m_takeover: "Takeover?", m_ports: "Open ports", m_exposed: "Exposed",
    posture_title: "DNS / email posture", p_spf: "SPF", p_dmarc: "DMARC", p_dkim: "DKIM", p_caa: "CAA",
    p_mta_sts: "MTA-STS", p_tls_rpt: "TLS-RPT", p_bimi: "BIMI", p_dnssec: "DNSSEC",
    kev_tip: "CISA KEV: known exploited vulnerability", epss_tip: "FIRST EPSS: probability of exploitation within 30 days",
    lk_title: "Lookalike domains", lk_help: "Typo, character-swap and TLD variants (e.g. domains registered for phishing). DNS lookups only; the found sites are not opened.",
    ext_title: "Extended discovery", ext_help: "Related domains (shared name servers, certificates), public code on GitHub (hostnames, masked secret patterns) and cloud storage named after the organization. Read-only; no content is downloaded and no credential is tested.",
    ext_related: "Related domains", ext_code: "Public code (GitHub)", ext_cloud: "Cloud storage", ext_running: "Running…",
    ext_kw_ph: "company, product (optional)", ext_ns: "Own name servers: {0}", ext_hosts: "Hostnames in code", ext_path: "File",
    ext_secrets: "Secret pattern (masked)", ext_provider: "Provider", ext_name: "Name", ext_state: "State", ext_listable: "publicly listable",
    lk_go: "Find lookalike domains", lk_running: "Searching…", lk_kind: "Kind", lk_sum: "{0} registered variants out of {1} candidates ({2}).",
    p_mx: "MX", p_ns: "NS", p_wildcard: "Wildcard DNS", p_present: "present", p_missing: "missing", p_none: "none",
    wildcard_warn: "Wildcard DNS active ({0}) — “*.” may resolve anything; such hosts are flagged.",
    active_title: "Active scan", active_help: "Touches the discovered hosts: port scan, HTTP/TLS + technology fingerprint, takeover confirmation.",
    active_go: "Start active scan", active_hint: "Passive discovery found almost no hosts — the domain likely uses a wildcard certificate or has no apex record. Enable DNS brute-force (pre-checked) to surface common subdomains (e.g. app, api).", active_running: "Active scan running…", active_done: "Active scan done",
    o_ports: "Ports", o_intensity: "Intensity", o_extra: "Extra",
    p_service: "Service", p_common: "Common (~1100)", p_full: "Full (1–65535)", p_custom: "Custom",
    ph_custom: "22,80,443,8000-8100",
    i_polite: "Polite", i_normal: "Normal", i_aggressive: "Aggressive",
    x_brute: "DNS brute (prefix wordlist)", x_private: "Include private IPs",
    f_all: "All", f_live: "Live", f_exposed: "Exposed", f_cve: "CVE", f_svc: "Tools", f_takeover: "Takeover", f_sub: "Subdomain", f_dead: "Dead",
    sub_tag: "subdomain",
    filter_ph: "Filter by host / IP / ASN / service…",
    col_graph: "Graph", col_md: "Report", col_xlsx: "XLSX", col_export_json: "JSON", col_export_csv: "CSV",
    none: "No matches.", no_hosts: "No hosts.",
    d_ips: "IP addresses", d_cname: "CNAME", d_source: "Source", d_ports: "Open ports", d_sans: "TLS SAN (new names)",
    d_tech: "Technology", d_exposed: "Exposed service", d_takeover: "Possible takeover", d_vuln: "Exposure / vulnerability", d_pq: "Quantum resilience (TLS)", m_pq: "PQ key exchange", d_cve: "Known vulnerability (CVE)", d_cve_ver: "Known CVE — by version", d_cve_fp: "Known CVE — by fingerprint", m_cve: "CVE hits", d_svc: "Exposed tool", m_svc: "Exposed tool",
    cve_title: "Known vulnerabilities (CVE)", cve_help: "From live hosts’ headers: product+version → known critical CVE (version-based, not exploitation).", cve_go: "Start CVE check", cve_running: "CVE check running…", cve_done: "CVE check done", cve_scanning: "CVE / version check",
    cve_info_sum: "What does the check look for?", cve_info_a: "A) By version (Server / X-Powered-By header):", cve_info_b: "B) By fingerprint (gentle GET):",
    svc_title: "Exposed tools (AI / low-code / monitoring)", svc_help: "Gentle GETs on live hosts: Flowise, Langflow, n8n, Open WebUI, Ollama, Grafana, Cacti… → product + version + auth state + known vulnerable version (not exploitation).", svc_go: "Start tool discovery", svc_running: "Tool discovery running…", svc_done: "Tool discovery done", svc_scanning: "Tool fingerprint / version",
    seo_title: "SEO / AI visibility", seo_help: "Only on the selected sites: indexability, redirects, canonical, meta, hreflang, structured data, content without JS, robots/sitemap/llms.txt, AI crawler access. Defaults to the domain's main site.",
    seo_go: "Start SEO audit", seo_running: "SEO audit running…", seo_done: "Done", seo_scanning: "SEO audit",
    seo_quick: "Quick pass on the other candidates (home page: status, title, noindex, text without JS)", seo_url_ph: "manual URL (a host from the inventory or the domain)", seo_add: "Add", seo_manual: "manual",
    seo_excl_sum: "Excluded hosts", seo_cands: "Candidates (tick = full audit)", seo_nocands: "No website candidates in the inventory; add a URL manually.",
    seo_score: "pts", seo_members: "merged", seo_full: "Full audit", seo_quick_res: "Quick pass", seo_none_sel: "Select at least one site.",
    seo_too_many: "Too many selected", seo_findings: "Findings", seo_nofind: "No findings.", seo_bots: "AI and search bots", seo_req: "requests",
    seo_words: "words without JS", seo_cat_access: "Access", seo_cat_redirect: "Redirects", seo_cat_canonical: "Canonical", seo_cat_meta: "Meta",
    seo_cat_content: "Content", seo_cat_schema: "Struct. data", seo_cat_i18n: "Languages", seo_cat_images: "Images", seo_cat_ai: "AI",
    seo_robots_ok: "robots: allowed", seo_robots_no: "robots: blocked", seo_v_ok: "ok", seo_v_likely_blocked: "likely blocked", seo_v_challenge: "challenge page",
    seo_v_pay_per_crawl: "402 pay per crawl", seo_v_error: "error", seo_p_training: "training", seo_p_search: "search", seo_p_user: "user fetch",
    seo_notmeasured: "Not measurable from outside: indexed pages, rankings/CTR (Search Console), backlinks, Google Business Profile, real AI citations, actual bot traffic.",
    svc_info_sum: "What does the check look for?", svc_info_ai: "AI / low-code:", svc_info_mon: "Monitoring:",
    svc_info_ollama: "Ollama API — version, open /api/tags (no auth), Probllama RCE (CVE-2024-37032)", svc_info_openwebui: "Open WebUI — version, open signup / disabled auth", svc_info_flowise: "Flowise — version, UI without auth, auth bypass (CVE-2024-31621)", svc_info_langflow: "Langflow — version, unauth RCE (CVE-2025-3248)", svc_info_n8n: "n8n — version, unconfigured (open owner signup)",
    svc_info_grafana: "Grafana — version, path traversal (CVE-2021-43798)", svc_info_cacti: "Cacti — version, known RCE (< 1.2.27)", svc_info_other: "Zabbix, Netdata, Prometheus, Portainer — reachability + version",
    cve_info_php2shell: "PHP php2shell RCE — CVE-2026-109618 / CVE-2026-109619", cve_info_phpcgi: "PHP-CGI argument injection (RCE) — CVE-2024-4577 (Windows+CGI)", cve_info_apache_pt: "Apache path traversal → RCE — CVE-2021-41773 / CVE-2021-42013 (2.4.49/2.4.50)", cve_info_apache_proxy: "Apache mod_proxy SSRF — CVE-2021-40438 (≤2.4.48)", cve_info_conf_ognl: "Confluence OGNL injection (RCE) — CVE-2022-26134", cve_info_conf_bypass: "Confluence broken access control — CVE-2023-22515", cve_info_atlassian_fileread: "Confluence/Jira unauthenticated arbitrary file read — CVE-2026-21589", cve_info_wp2shell: "WordPress wp2shell RCE (unauthenticated) — CVE-2026-63030 / CVE-2026-60137", cve_info_owncloud: "ownCloud WebDAV auth bypass — CVE-2023-49105", cve_info_sharepoint: "SharePoint missing-authentication privilege elevation — CVE-2026-56164",
    sub_title: "Subdomain discovery", sub_help: "CT-based subdomain discovery for the loaded domains; new hosts are added to the inventory (passive).",
    sub_go: "Start subdomain discovery", sub_running: "Subdomain discovery running…", sub_done: "Subdomain discovery done",
    sub_enumerating: "Processing domains (CT)", sub_resolving: "Resolving subdomains",
    scanpick_title: "Scans", scanpick_help: "Run them all at once, or pick individually below. SEO runs separately — not part of “Run all”.",
    all_go: "Run all (no SEO)", all_running: "Scans running…",
    t_port: "Port", t_svc: "Service", t_detail: "Detail", t_rtt: "RTT",
    p_silent: "no response – unconfirmed (may be a firewall, local security software or a middlebox)",
    live_yes: "live", live_no: "dead", exposed: "exposed", wild: "wildcard", confirmed: "confirmed", suspected: "suspected",
    hist_title: "Previous scans", hist_empty: "No scans yet.",
    confirm_del: "Delete this scan?",
    err_start: "Could not start the scan.", err_load: "Unreachable.",
    footer_a: "sadrobot · domain-recon", footer_b: "Authorised targets only",
  },
};

const LANGS = ["hu", "en"];
function pickLang() {
  let s = null;
  try { s = localStorage.getItem("lang"); } catch (e) { /* private */ }
  if (s && LANGS.includes(s)) return s;
  const nav = (navigator.languages || [navigator.language || ""]).map(x => String(x).slice(0, 2).toLowerCase());
  return nav.find(x => LANGS.includes(x)) || "en";
}
let LANG = pickLang();

function t(key, ...args) {
  const s = (I18N[LANG] && I18N[LANG][key]) ?? I18N.hu[key] ?? key;
  return String(s).replace(/\{(\d)\}/g, (_, i) => args[+i] ?? "");
}

function applyStatic() {
  document.documentElement.lang = LANG;
  document.title = t("title");
  document.querySelectorAll("[data-i18n]").forEach(el => { el.textContent = t(el.dataset.i18n); });
  document.querySelectorAll("[data-i18n-ph]").forEach(el => { el.setAttribute("placeholder", t(el.dataset.i18nPh)); });
  document.querySelectorAll("[data-i18n-aria]").forEach(el => { el.setAttribute("aria-label", t(el.dataset.i18nAria)); });
  document.querySelectorAll(".langs button").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.lang === LANG)));
}

function setLang(l) {
  if (!LANGS.includes(l)) return;
  LANG = l;
  try { localStorage.setItem("lang", l); } catch (e) { /* private */ }
  applyStatic();
}

// ---- magyarázatok a hover-infóhoz (port / rekord / jelzés) ----
const EXPLAIN = {
  ports: {
    hu: {
      21: "FTP – fájlátvitel, gyakran titkosítatlan.", 22: "SSH – távoli terminál; erős hitelesítés kell.",
      23: "Telnet – titkosítatlan távoli elérés, kerülendő.", 25: "SMTP – levélküldés a szerverek között.",
      53: "DNS – névfeloldás (TCP: zónaátvitel is lehet).", 80: "HTTP – webkiszolgáló (titkosítatlan).",
      110: "POP3 – levélletöltés.", 143: "IMAP – levélhozzáférés.", 443: "HTTPS – titkosított web.",
      445: "SMB – Windows fájlmegosztás; publikusan veszélyes.", 465: "SMTPS – titkosított levélküldés.",
      587: "Submission – hitelesített levélfeladás.", 993: "IMAPS.", 995: "POP3S.",
      1433: "MSSQL – adatbázis; ne legyen publikus.", 3306: "MySQL – adatbázis; ne legyen publikus.",
      3389: "RDP – távoli asztal; publikusan kockázatos.", 5432: "PostgreSQL – adatbázis; ne legyen publikus.",
      5900: "VNC – távoli képernyő; publikusan kockázatos.", 6379: "Redis – gyakran auth nélkül; kritikus ha kitett.",
      8080: "HTTP-alt – másodlagos webport.", 8443: "HTTPS-alt – másodlagos titkosított web.",
      9200: "Elasticsearch – adat; auth nélkül súlyos szivárgás.", 11211: "Memcached – cache; UDP-amplifikáció.",
      27017: "MongoDB – adatbázis; auth nélkül súlyos.", 2375: "Docker API – titkosítatlan; teljes gazdagép-átvétel.",
    },
    en: {
      21: "FTP – file transfer, often unencrypted.", 22: "SSH – remote shell; needs strong auth.",
      23: "Telnet – unencrypted remote access, avoid.", 25: "SMTP – server-to-server mail.",
      53: "DNS – name resolution (TCP may allow zone transfer).", 80: "HTTP – web server (unencrypted).",
      110: "POP3 – mail retrieval.", 143: "IMAP – mail access.", 443: "HTTPS – encrypted web.",
      445: "SMB – Windows file sharing; dangerous if public.", 465: "SMTPS – encrypted mail send.",
      587: "Submission – authenticated mail send.", 993: "IMAPS.", 995: "POP3S.",
      1433: "MSSQL – database; should not be public.", 3306: "MySQL – database; should not be public.",
      3389: "RDP – remote desktop; risky if public.", 5432: "PostgreSQL – database; should not be public.",
      5900: "VNC – remote screen; risky if public.", 6379: "Redis – often no auth; critical if exposed.",
      8080: "HTTP-alt – secondary web port.", 8443: "HTTPS-alt – secondary encrypted web.",
      9200: "Elasticsearch – data; no auth means leakage.", 11211: "Memcached – cache; UDP amplification.",
      27017: "MongoDB – database; severe if no auth.", 2375: "Docker API – unencrypted; full host takeover.",
    },
  },
  rec: {
    hu: {
      spf: "SPF – mely szerverek küldhetnek levelet a domain nevében (hamisítás ellen).",
      dmarc: "DMARC – mi történjen a hamisított levéllel (karantén/elutasítás) + jelentés.",
      dkim: "DKIM – a levelek kriptográfiai aláírása selectorral.",
      mta_sts: "MTA-STS – a küldő szerverek csak titkosítva és érvényes tanúsítvánnyal kézbesíthetnek (TXT _mta-sts).",
      tls_rpt: "TLS-RPT – jelentés a sikertelen titkosított kézbesítésekről (TXT _smtp._tls).",
      bimi: "BIMI – a márka logója a levelezőkliensekben (DMARC kell hozzá).",
      dnssec: "DNSSEC – a DNS-válaszok aláírva (a szülőzónában DS-rekord van), hamisítás ellen.",
      idb: "Shodan InternetDB: a Shodan korábbi, passzív adatai az IP-ről (portok, ismert CVE-k). Harmadik féltől származó, lehet elavult.",
      favicon: "A favicon Shodan-kompatibilis hash-e: azonos hash = valószínűleg azonos alkalmazás. A Shodanon erre kereshető.",
      caa: "CAA – mely hitelesítő adhat ki tanúsítványt a domainre.",
      mx: "MX – a domain levelezőszerverei.", ns: "NS – a domain névszerverei.",
      cname: "CNAME – a host egy másik névre mutat (alias).", ptr: "PTR – az IP-hez tartozó visszirányú név.",
      asn: "ASN – az IP-t birtokló hálózat (szolgáltató/szervezet).",
      takeover: "Lógó CNAME egy külső szolgáltatásra, amely átvehető lehet, ha a szolgáltatásnál nincs beállítva.",
      wildcard: "A domain „*.” rekordja bármely aldomént feloldja — a találat lehet, hogy nem valódi host.",
      exposed: "Kockázatos szolgáltatás kívülről elérhető — érdemes tűzfal mögé tenni.",
      cve: "Ismert kritikus CVE a detektált termék/verzió alapján (fejléc). Verzió-alapú jelzés, nem kihasználás — a verzióegyezés nem bizonyít kihasználhatóságot.",
      pq: "A TLS kulcscseréje kvantum-biztos-e. Klasszikus (RSA/ECDHE) esetén a ma lehallgatott forgalom később kvantumgéppel visszafejthető (harvest-now, decrypt-later); a hibrid ML-KEM ez ellen véd.",
    },
    en: {
      spf: "SPF – which servers may send mail for the domain (anti-spoofing).",
      dmarc: "DMARC – what to do with spoofed mail (quarantine/reject) + reporting.",
      dkim: "DKIM – cryptographic signing of mail via a selector.",
      mta_sts: "MTA-STS – senders must deliver over TLS with a valid certificate (TXT _mta-sts).",
      tls_rpt: "TLS-RPT – reports about failed encrypted deliveries (TXT _smtp._tls).",
      bimi: "BIMI – brand logo in mail clients (requires DMARC).",
      dnssec: "DNSSEC – DNS answers are signed (DS record in the parent zone), against spoofing.",
      idb: "Shodan InternetDB: Shodan's earlier, passive data about the IP (ports, known CVEs). Third-party, may be stale.",
      favicon: "Shodan-compatible favicon hash: same hash = likely the same application. Searchable on Shodan.",
      caa: "CAA – which CA may issue certificates for the domain.",
      mx: "MX – the domain's mail servers.", ns: "NS – the domain's name servers.",
      cname: "CNAME – the host points to another name (alias).", ptr: "PTR – reverse name for the IP.",
      asn: "ASN – the network that owns the IP (provider/org).",
      takeover: "Dangling CNAME to an external service that may be claimable if unconfigured there.",
      wildcard: "The domain's “*.” record resolves any subdomain — a hit may not be a real host.",
      exposed: "A risky service is reachable externally — consider putting it behind a firewall.",
      cve: "A known critical CVE based on the detected product/version (from headers). Version-based signal, not exploitation — a version match does not prove exploitability.",
      pq: "Whether the TLS key exchange is quantum-safe. With classical (RSA/ECDHE) traffic captured today can be decrypted later by a quantum computer (harvest-now, decrypt-later); hybrid ML-KEM protects against this.",
    },
  },
};

function explainPort(port, name) {
  const m = EXPLAIN.ports[LANG] || EXPLAIN.ports.hu;
  return m[port] || `${name || "?"} – ${port}/tcp`;
}
function explainRec(key) {
  const m = EXPLAIN.rec[LANG] || EXPLAIN.rec.hu;
  return m[key] || "";
}
