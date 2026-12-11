"""A feltérképezés motorja két fázisban.

PASSZÍV (alapból fut) – a célpontot közvetlenül nem érinti:
  enumerate → több nyilvános forrás (certspotter, crt.sh, anubis, wayback, hackertarget)
  wildcard  → wildcard-DNS felismerés
  resolve   → DNS A/AAAA/CNAME (élő/nem élő)
  enrich    → reverse DNS (PTR) + ASN/ország/szervezet (Team Cymru), IP-nként egyszer
  posture   → apex DNS: MX/NS/TXT/CAA/SPF/DMARC/DKIM
  takeover  → lógó CNAME ismert szolgáltatásra (DNS-alapú gyanú)

AKTÍV (külön indítva) – a célpontot megérinti:
  scan        → nyitott TCP-portok (service/common/full/custom, intenzitás)
  fingerprint → banner, HTTP státusz/Server/title, TLS CN/SAN, technológia
  takeover+   → a gyanús hostok HTTP-ujjlenyomatos megerősítése
  exposed     → kockázatos kitett szolgáltatások jelzése

Csak engedélyezett célpontot vizsgálj.
"""
from __future__ import annotations

import asyncio
import weakref
import ipaddress
import os
import socket
import time

import httpx

from . import enrich, subscriber
from . import brandefense, discovery, extdisc
from . import fingerprint as fp
from . import netchecks as nc
from . import cveintel
from . import cvescan
from . import favicon
from . import lookalike
from . import probe_services
from . import pqscan, tlsposture
from . import seocheck
from . import takeover
from . import contentdiff
from . import edge
from . import apiinv
from . import supply
from . import dnsactive, kemtrail, mobileapps, routing, udpscan
from . import sources
from . import oidccheck, pin, vulncheck
from .psl import registrable
from .ports import EXPECTED_WEB, TLS_PORTS, resolve_profile, svc

UA = "domain-recon/0.2 (+sadrobot; attack-surface mapping)"

COMMON_PREFIXES = [
    "www", "mail", "smtp", "imap", "pop", "webmail", "ns1", "ns2", "dns", "mx", "mx1", "mx2",
    "api", "api2", "apigw", "app", "apps", "admin", "portal", "dev", "test", "testing", "staging",
    "stage", "uat", "qa", "sandbox", "demo", "beta", "cdn", "static", "assets", "img", "images",
    "media", "files", "download", "downloads", "vpn", "remote", "gw", "gateway", "proxy", "edge",
    "git", "gitlab", "github", "jenkins", "ci", "cd", "jira", "confluence", "wiki", "docs", "doc",
    "blog", "shop", "store", "login", "auth", "sso", "id", "identity", "account", "accounts", "my",
    "secure", "status", "monitor", "monitoring", "grafana", "kibana", "prometheus", "metrics",
    "db", "sql", "mysql", "postgres", "redis", "mongo", "ftp", "sftp", "backup", "backups", "old",
    "new", "intranet", "extranet", "cloud", "m", "mobile", "wap", "ads", "ad", "crm", "erp", "hr",
    "support", "help", "helpdesk", "ticket", "mail2", "owa", "exchange", "autodiscover", "lync",
    "vpn2", "ssl", "web", "web1", "web2", "ns", "ns3", "smtp2", "relay", "mta", "internal", "corp",
    "partner", "partners", "client", "clients", "customer", "api-dev", "api-test", "stg", "prod",
]

INTENSITY = {
    "polite":     (12, 2, 3.0, 6.0, 0.4),
    "normal":     (64, 4, 2.0, 5.0, 0.1),
    "aggressive": (250, 8, 1.2, 4.0, 0.0),
}

_ENGINES: dict[str, set["Engine"]] = {}      # scan_id -> a most futó fázisok (egy vizsgálaton több is futhat egyszerre)
_GSEMS: "weakref.WeakKeyDictionary" = weakref.WeakKeyDictionary()   # eseményhurkonként egy, folyamatszintű socket-korlát


def global_sem() -> asyncio.Semaphore:
    """Folyamatszintű socket-korlát (RECON_MAX_SOCKETS): minden vizsgálat, fázis és AI-ügynök ugyanazon osztozik.
    Eseményhurkonként egy példány (a Semaphore a hurokhoz kötődik)."""
    loop = asyncio.get_running_loop()
    sem = _GSEMS.get(loop)
    if sem is None:
        sem = _GSEMS[loop] = asyncio.Semaphore(max(1, int(os.getenv("RECON_MAX_SOCKETS", "512"))))
    return sem


def is_public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global and not a.is_multicast


MAX_SCAN_IPS = 4   # egy host legfeljebb ennyi címét szkenneljük (round-robin DNS / sok AAAA ellen)


def scan_ips(ips: list[str], limit: int = MAX_SCAN_IPS) -> list[str]:
    """A szkennelendő címek: IPv4 és IPv6 felváltva (így mindkét család sorra kerül), legfeljebb `limit` darab."""
    v4 = [i for i in dict.fromkeys(ips) if ":" not in i]
    v6 = [i for i in dict.fromkeys(ips) if ":" in i]
    out = []
    for k in range(max(len(v4), len(v6))):
        out += [x[k] for x in (v4, v6) if k < len(x)]
    return out[:limit]


def scannable(ip: str, allow_private: bool) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:   # ::ffff:127.0.0.1 a beágyazott IPv4-ként számít
        a = a.ipv4_mapped
    if a.is_loopback or a.is_link_local or a.is_unspecified or a.is_reserved or a.is_multicast:
        return False
    if a.is_global:
        return True
    return allow_private


# Az aktív fázis által írt host-mezők (a többi fázis eredményét nem írja felül).
TLS_MAX_PORTS = 4    # hostonként ennyi TLS-portra készül TLS-posture (RECON_TLS_POSTURE=0 kikapcsolja)
EDGE_PORTS = (443, 80)   # CDN/felhő-IP-n csak ezek, a host nevére (nincs portszken: az edge más ügyfeleké is)
PQ_MAX_PORTS = 6     # hostonként ennyi TLS-portot mér a kvantum-próba (portonként 1–3 rövid kapcsolat)
_ACTIVE_FIELDS = ("ports", "scanned", "edge_scan", "tech", "exposed_flags", "vuln", "pq", "tls", "takeover", "tls_sans", "favicon",
                   "content_hash", "content_len", "content_diff")
# Shodan InternetDB (kulcs nélküli, nem kereskedelmi célra ingyenes passzív adat): IP-nként egy kérés, ~2/s.
INTERNETDB = os.getenv("RECON_INTERNETDB", "1") == "1"
INTERNETDB_MAX = int(os.getenv("RECON_INTERNETDB_MAX", "200"))
# A kitett eszközök / CVE fázisban egyszerre vizsgált hostok minimuma (kíméletes módban is): ezek könnyű GET-ek,
# a hostonkénti detektor-párhuzamosságot a probe_services korlátozza.
LIGHT_HOSTS = int(os.getenv("RECON_LIGHT_HOSTS", "6"))


class Cancelled(Exception):
    pass


class Engine:
    def __init__(self, db, scan_id: str, domain: str, opts: dict):
        self.db = db
        self.id = scan_id
        self.domain = domain.strip().lower().rstrip(".")
        self.opts = opts
        self.profile, self.profile_name = resolve_profile(opts.get("ports", "service"), opts.get("custom_ports", ""))
        inten = opts.get("intensity", "polite")
        self.pc, self.hc, self.ptimeout, self.ftimeout, self.hdelay = INTENSITY.get(inten, INTENSITY["polite"])
        self.allow_private = bool(opts.get("allow_private"))
        self.do_ports = opts.get("scan_ports", True)
        self.brute = bool(opts.get("brute"))
        self.target_kind = opts.get("target_kind", "domain")      # "domain" | "ip" | "hostlist"
        self.target_ips = opts.get("target_ips") or []
        self.target_hosts = opts.get("target_hosts") or []         # hostlist mód: megadott domainek (XLS/CSV-import)
        self.target_total = int(opts.get("target_total") or 0)
        self.max_hosts = int(os.getenv("RECON_MAX_HOSTS", "750"))
        self._ip_ports: dict[str, "asyncio.Future[list[int]]"] = {}   # IP -> egyetlen futó/kész portscan (duplikáció ellen)
        self._ip_edge: dict = {}   # (CDN/felhő-IP, portok) -> csak webport-próba (EDGE_PORTS)
        self._canceled = False

    def _check(self):
        if self._canceled:
            raise Cancelled()

    def cancel(self):
        self._canceled = True

    @property
    def _gsem(self) -> asyncio.Semaphore:
        return global_sem()

    def _register(self):
        _ENGINES.setdefault(self.id, set()).add(self)

    def _unregister(self):
        engs = _ENGINES.get(self.id)
        if engs is not None:
            engs.discard(self)
            if not engs:
                _ENGINES.pop(self.id, None)

    # ============================ PASSZÍV ============================
    async def run_passive(self):
        if self.target_kind == "ip":
            await self.run_passive_ips()
            return
        if self.target_kind == "hostlist":
            await self.run_passive_hosts()
            return
        self.db.set_status(self.id, "running", stage="enumerate", active_status="none")
        self._register()
        try:
            async with httpx.AsyncClient(headers={"User-Agent": UA}, follow_redirects=True) as client:
                # 1) források + wildcard
                self.db.set_progress(self.id, "enumerate", 0, 0)
                src_rep: dict = {}
                (hosts, ip_hint), wildcard = await asyncio.gather(
                    sources.gather(self.domain, client, report=src_rep),
                    enrich.detect_wildcard(self.domain))
                self._note_sources(self.domain, src_rep)
                cand = sorted(h for h in hosts if h == self.domain or h.endswith("." + self.domain))
                cand = self._drop_subscriber(cand)
                if len(cand) > self.max_hosts:
                    self.db.set_note(self.id, f"{len(cand)} jelölt host → az első {self.max_hosts} feldolgozva (RECON_MAX_HOSTS).")
                    cand = cand[:self.max_hosts]
                self.db.set_wildcard(self.id, sorted(wildcard))
                self.db.set_counts(self.id, len(cand), 0, 0)

                # 2) feloldás
                resolved = await self._resolve_all(cand, wildcard)

                # 3) gazdagítás (IP-nként egyszer: PTR + ASN)
                await self._enrich(resolved)

                # 4) domain-posture (apex)
                self.db.set_progress(self.id, "posture", 0, 1)
                posture = await enrich.domain_posture(self.domain)
                posture["delegation"] = await takeover.delegation_check(self.domain, posture)
                self.db.set_posture(self.id, posture)

                # 5) takeover-gyanú (DNS-alapú)
                await self._mark_takeover(resolved, wildcard)

                live = sum(1 for i in resolved.values() if i["ips"])
                self.db.set_counts(self.id, len(cand), live, 0)
            self.db.set_progress(self.id, "done", 1, 1)
            self.db.set_status(self.id, "done")
        except Cancelled:
            self.db.set_status(self.id, "canceled", error="A felhasználó megszakította.")
        except Exception as e:  # noqa: BLE001
            self.db.set_status(self.id, "error", error=f"{e.__class__.__name__}: {e}"[:300])
        finally:
            self._unregister()

    async def run_passive_ips(self):
        """IP / IP-tartomány passzív leltára: minden cél-IP egy host, reverse DNS (PTR) + ASN/ország/org.
        Nincs CT-felsorolás / wildcard / DNS-posture / takeover. Az aktív fázis adja a nyitott portokat."""
        self.db.set_status(self.id, "running", stage="enrich", active_status="none")
        self._register()
        try:
            ips = self.target_ips[:self.max_hosts]
            if self.target_total and self.target_total > len(ips):
                self.db.set_note(self.id, f"{self.target_total} cím a tartományban → az első {len(ips)} feldolgozva (RECON_MAX_HOSTS).")
            self._n_cand = len(ips)
            resolved: dict[str, dict] = {}
            for ip in ips:
                self._check()
                pub = is_public(ip)
                info = {"ips": [ip], "public_ips": [ip] if pub else [], "cname": None,
                        "v4": [ip] if ":" not in ip else [], "v6": [ip] if ":" in ip else [],
                        "ips_info": [], "ip_target": True}
                resolved[ip] = info
                self.db.upsert_host(self.id, ip, {**info, "alive": True, "wildcard": False, "ports": [], "scanned": False})
            self.db.set_counts(self.id, len(ips), len(ips), 0)
            await self._enrich(resolved)              # PTR + ASN, ips_info visszaírása
            self.db.set_progress(self.id, "done", 1, 1)
            self.db.set_status(self.id, "done")
        except Cancelled:
            self.db.set_status(self.id, "canceled", error="A felhasználó megszakította.")
        except Exception as e:  # noqa: BLE001
            self.db.set_status(self.id, "error", error=f"{e.__class__.__name__}: {e}"[:300])
        finally:
            self._unregister()

    async def run_passive_hosts(self):
        """Domain-lista passzív leltára (XLS/CSV-import): minden megadott domaint felold (A/AAAA, PTR/ASN),
        él/nem él. Nincs CT-enumeráció / wildcard / posture / takeover / brute — az aktív és a CVE fázis
        ráhúzható, teljes passzív pedig domainenként külön indítható. A megadott IP-ket is beveszi (ip-host)."""
        self.db.set_status(self.id, "running", stage="resolve", active_status="none")
        self._register()
        try:
            hosts = self.target_hosts[:self.max_hosts]
            ips = self.target_ips[:max(0, self.max_hosts - len(hosts))]
            if self.target_total and self.target_total > len(hosts) + len(ips):
                self.db.set_note(self.id, f"{self.target_total} célpont → az első {len(hosts) + len(ips)} "
                                          f"feldolgozva (RECON_MAX_HOSTS).")
            resolved: dict[str, dict] = {}
            # megadott IP-k mint ip-hostok (mint az IP-leltárnál)
            for ip in ips:
                self._check()
                pub = is_public(ip)
                info = {"ips": [ip], "public_ips": [ip] if pub else [], "cname": None,
                        "v4": [ip] if ":" not in ip else [], "v6": [ip] if ":" in ip else [],
                        "ips_info": [], "ip_target": True}
                resolved[ip] = info
                self.db.upsert_host(self.id, ip, {**info, "alive": True, "wildcard": False, "ports": [], "scanned": False})
            self.db.set_counts(self.id, len(hosts) + len(ips), len(ips), 0)
            # domainek feloldása (üres wildcard-halmaz → nincs wildcard-jelölés)
            res2 = await self._resolve_all(hosts, set())
            resolved.update(res2)
            await self._enrich(resolved)              # PTR + ASN, ips_info visszaírása
            live = len(ips) + sum(1 for i in res2.values() if i["ips"])
            self.db.set_counts(self.id, len(hosts) + len(ips), live, 0)
            self.db.set_progress(self.id, "done", 1, 1)
            self.db.set_status(self.id, "done")
        except Cancelled:
            self.db.set_status(self.id, "canceled", error="A felhasználó megszakította.")
        except Exception as e:  # noqa: BLE001
            self.db.set_status(self.id, "error", error=f"{e.__class__.__name__}: {e}"[:300])
        finally:
            self._unregister()

    async def run_subdomains(self):
        """Domain-leltár külön fázisa: a betöltött domainekre CT-alapú aldomén-felderítés (sources.gather) +
        wildcard + feloldás + gazdagítás; az ÚJ hostok a leltárhoz adódnak. Cap: RECON_MAX_HOSTS."""
        self.db.set_status(self.id, "done", sub_status="running")
        self.db.set_sub_progress(self.id, "enumerate", 0, 0)
        self._register()
        try:
            bases = [b for b in self.target_hosts if b]
            resolved = await self._discover(bases, {"from_sub": True},
                                            progress=lambda st, d, t: self.db.set_sub_progress(self.id, st, d, t))
            hosts_now = self.db.hosts(self.id)
            live = sum(1 for h in hosts_now if h.get("alive"))
            self.db.set_counts(self.id, len(hosts_now), live,
                               sum(len(h.get("ports", [])) for h in hosts_now))
            added = len(resolved)                              # ennyi új host került ténylegesen a leltárhoz
            self.db.set_sub_progress(self.id, "done", added, added)
            self.db.set_status(self.id, "done", sub_status="done")
        except Cancelled:
            self.db.set_status(self.id, "done", sub_status="canceled")
        except Exception as e:  # noqa: BLE001
            self.db.set_status(self.id, "done", sub_status="error", error=f"{e.__class__.__name__}: {e}"[:300])
        finally:
            self._unregister()

    def _note_sources(self, base: str, rep: dict) -> None:
        """A passzív források állapotát a vizsgálathoz (scans.sources + megjegyzés) és az AI-nak (last_sources) adja."""
        self.last_sources = {**getattr(self, "last_sources", {}), base: rep}
        try:
            self.db.set_sources(self.id, base, rep)
            msg = sources.summarize(rep)
            if msg:
                self.db.add_note(self.id, f"{base}: {msg}")
        except Exception:  # noqa: BLE001  – a jelzés nem akaszthatja meg a felderítést
            pass

    def _drop_subscriber(self, names: list[str]) -> list[str]:
        """Előfizetői PTR-nevek (`*.dsl.pool.<isp>`) kihagyása; a darabszám a `subscriber_skipped`-ben és a note-ban."""
        kept, dropped = subscriber.split(names)
        if dropped:
            self.subscriber_skipped = getattr(self, "subscriber_skipped", 0) + len(dropped)
            self.db.set_note(self.id, f"{self.subscriber_skipped} előfizetői (ügyfél) reverse-DNS név kihagyva "
                                      f"(RECON_KEEP_SUBSCRIBER=1-gyel visszakapcsolható).")
        return kept

    async def _discover(self, bases: list[str], extra: dict | None = None, progress=None) -> dict[str, dict]:
        """CT-alapú aldomén-felderítés a megadott domainekre (sources.gather + wildcard), az ÚJ hostok
        feloldása + gazdagítása a leltárba (`extra` mezőkkel). Cap: RECON_MAX_HOSTS. -> az új hostok."""
        progress = progress or (lambda st, d, t: None)
        existing = {h["host"] for h in self.db.hosts(self.id)}
        all_cand: set[str] = set()
        wildcards: set[str] = set()
        total_b = len(bases)
        done_b = 0
        bsem = asyncio.Semaphore(8)      # párhuzamos felderítés domainenként
        async with httpx.AsyncClient(headers={"User-Agent": UA}, follow_redirects=True) as client:
            async def enum_one(base: str):
                nonlocal done_b
                self._check()
                rep: dict = {}
                try:   # a sources.gather forrásonként már időkorlátos (crt.sh ~40s), ezért itt nincs külön wait_for
                    (hosts, _hint), wc = await asyncio.gather(
                        sources.gather(base, client, report=rep), enrich.detect_wildcard(base))
                except Exception:  # noqa: BLE001  – váratlan hiba: ezt a domaint kihagyjuk, de jelezzük
                    hosts, wc = [], []
                    rep = {"all": {"status": "error", "n": 0, "error": "váratlan hiba"}}
                self._note_sources(base, rep)
                wildcards.update(wc)
                all_cand.add(base)
                for h in hosts:
                    if h == base or h.endswith("." + base):
                        all_cand.add(h)
                done_b += 1
                progress("enumerate", done_b, total_b)

            async def guarded(base: str):
                async with bsem:
                    await enum_one(base)
            await asyncio.gather(*(guarded(b) for b in bases))
        room = max(0, self.max_hosts - len(existing))
        new = sorted(all_cand - existing)
        new = self._drop_subscriber(new)
        new = new[:room]
        if len(all_cand - existing) > room:
            self.db.set_note(self.id, f"{len(all_cand)} aldomén-jelölt → az első {room} új feldolgozva (RECON_MAX_HOSTS).")
        if wildcards:
            self.db.set_wildcard(self.id, sorted(set(self.db.get_scan(self.id).get("wildcard") or []) | wildcards))
        progress("resolve", 0, len(new))
        resolved = await self._resolve_all(new, wildcards, extra=extra)   # új hostok megjelölése
        await self._enrich(resolved)
        await self._mark_takeover(resolved, wildcards)   # mint a passzív fázisban (AI Recon / aldomén-fázis is)
        return resolved

    async def probe_names(self, base: str, extra: dict | None = None) -> dict:
        """Gyakori aldomén-nevek (COMMON_PREFIXES) feloldása egy domain alatt – akkor hasznos, ha a CT-napló
        csak wildcard tanúsítványt mutat. A wildcard-IP-re feloldó neveket kihagyja; a találatok a leltárba
        kerülnek (`add_hosts`). Csak DNS-lekérdezés. -> {"wildcard": bool, "added": [...], "tried": n}"""
        wildcard = await enrich.detect_wildcard(base)
        sem = asyncio.Semaphore(32)
        found: list[str] = []

        async def one(pfx: str):
            h = f"{pfx}.{base}"
            async with sem:
                self._check()
                info = await self._resolve(h)
            if info and info["ips"] and not set(info["ips"]).issubset(wildcard):
                found.append(h)

        await asyncio.gather(*(one(p) for p in COMMON_PREFIXES))
        res = await self.add_hosts(sorted(found), [], extra=extra) if found else {"added": [], "skipped": []}
        return {"wildcard": bool(wildcard), "added": res["added"], "tried": len(COMMON_PREFIXES)}

    async def add_hosts(self, hosts: list[str], ips: list[str] = (), extra: dict | None = None) -> dict:
        """Új célok közvetlen felvétele a leltárba (AI Recon): a hostnevek feloldása, az IP-k ip-hostként,
        PTR + ASN gazdagítás. Ami már bent van, kimarad. Cap: RECON_MAX_HOSTS. Nem dob kifelé (Cancelled-en kívül).
        -> {"added": [...], "skipped": [{"target", "reason"}]}"""
        inv = self.db.hosts(self.id)
        existing = {h["host"] for h in inv}
        ip_owner = {ip: h["host"] for h in inv for ip in h.get("ips") or []}
        room = max(0, self.max_hosts - len(existing))
        skipped = []
        want: list[str] = []
        for t in list(hosts) + list(ips):
            t = (t or "").strip().lower().rstrip(".")
            if t and t not in ips and subscriber.enabled() and subscriber.is_subscriber(t):
                self.subscriber_skipped = getattr(self, "subscriber_skipped", 0) + 1
                skipped.append({"target": t, "reason": "subscriber reverse-DNS name (customer line), not infrastructure"})
            elif not t or t in existing or t in want:
                skipped.append({"target": t, "reason": "already in inventory" if t else "empty"})
            elif t in ip_owner:
                skipped.append({"target": t, "reason": f"already covered by host {ip_owner[t]}"})
            elif len(want) >= room:
                skipped.append({"target": t, "reason": "host limit (RECON_MAX_HOSTS)"})
            else:
                want.append(t)
        ip_set = set(ips)
        resolved: dict[str, dict] = {}
        for ip in [t for t in want if t in ip_set]:
            pub = is_public(ip)
            info = {"ips": [ip], "public_ips": [ip] if pub else [], "cname": None,
                    "v4": [ip] if ":" not in ip else [], "v6": [ip] if ":" in ip else [],
                    "ips_info": [], "ip_target": True, **(extra or {})}
            resolved[ip] = info
            self.db.upsert_host(self.id, ip, {**info, "alive": True, "wildcard": False, "ports": [], "scanned": False})
        names = [t for t in want if t not in ip_set]
        res2 = await self._resolve_all(names, set(), extra=extra, keep_dead=False)   # az AI csak feloldhatót vesz fel
        for n in names:
            if n not in res2:
                skipped.append({"target": n, "reason": "does not resolve"})
        resolved.update(res2)
        await self._enrich(resolved)
        await self._mark_takeover(res2, set())
        hosts_now = self.db.hosts(self.id)
        self.db.set_counts(self.id, len(hosts_now), sum(1 for h in hosts_now if h.get("alive")),
                           sum(len(h.get("ports", [])) for h in hosts_now))
        return {"added": sorted(resolved), "skipped": skipped}

    async def _resolve_all(self, hosts: list[str], wildcard: set, extra: dict | None = None,
                           keep_dead: bool = True) -> dict[str, dict]:
        out: dict[str, dict] = {}
        total = len(hosts)
        sem = asyncio.Semaphore(32)
        done = 0
        self.db.set_progress(self.id, "resolve", 0, total)

        async def one(h: str):
            nonlocal done
            async with sem:
                info = await self._resolve(h)
            done += 1
            if done % 5 == 0 or done == total:
                self.db.set_progress(self.id, "resolve", done, total)
            if info and (keep_dead or info["ips"]):
                if extra:
                    info.update(extra)          # az info-ba kerül, hogy az _enrich visszaíráson is átmenjen
                is_wild = bool(info["ips"]) and set(info["ips"]).issubset(wildcard) and h != self.domain
                out[h] = info
                rec = {**info, "alive": bool(info["ips"]), "wildcard": is_wild,
                       "ports": [], "scanned": False}
                self.db.upsert_host(self.id, h, rec)

        await asyncio.gather(*(one(h) for h in hosts))
        return out

    async def _resolve(self, host: str) -> dict:
        """Mindig rekordot ad (a fel nem oldott jelölt is „nem élő” host marad). `resolve` = a feloldás állapota:
        ok | cname_only (csak CNAME, nincs cím) | nxdomain (a név nem létezik) | no_address (létezik, de nincs A/AAAA)
        | error (a feloldó hibázott / időtúllépés – NEM bizonyíték arra, hogy nincs)."""
        self._check()
        ips: list[str] = []
        status = "ok"
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
            for info in infos:
                ip = info[4][0]
                if ip not in ips:
                    ips.append(ip)
        except socket.gaierror as e:
            status = "nxdomain" if e.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -5)) else "error"
        except OSError:
            status = "error"
        cname = None
        _, cn = await nc.dns_query(host, "CNAME")
        if cn:
            cname = cn[0].rstrip(".")
        if ips:
            status = "ok"
        elif cname:
            status = "cname_only"
        return {"ips": ips, "public_ips": [i for i in ips if is_public(i)], "cname": cname,
                "v4": [i for i in ips if ":" not in i], "v6": [i for i in ips if ":" in i], "ips_info": [],
                "resolve": status}

    async def _enrich(self, resolved: dict[str, dict]):
        uniq = sorted({ip for i in resolved.values() for ip in i["ips"] if is_public(ip)})
        total = len(uniq)
        self.db.set_progress(self.id, "enrich", 0, total)
        cache: dict[str, dict] = {}
        sem = asyncio.Semaphore(16)
        done = 0

        async def one(ip: str):
            nonlocal done
            async with sem:
                self._check()
                ptr, asn = await asyncio.gather(enrich.reverse_dns(ip), enrich.asn_lookup(ip))
            cache[ip] = {"ip": ip, "ptr": ptr, **(asn or {})}
            done += 1
            self.db.set_progress(self.id, "enrich", done, total)

        await asyncio.gather(*(one(ip) for ip in uniq))
        if INTERNETDB and uniq:
            await self._internetdb(uniq[:INTERNETDB_MAX], cache)
        # visszaírás a hostokra
        for h, info in resolved.items():
            info["ips_info"] = [cache.get(ip, {"ip": ip}) for ip in info["ips"]]
            rec = {**info, "alive": bool(info["ips"]),
                   "wildcard": info.get("wildcard", False), "ports": [], "scanned": False}
            self.db.upsert_host(self.id, h, rec)

    async def _internetdb(self, ips: list[str], cache: dict[str, dict]) -> None:
        """Shodan InternetDB IP-nként (portok, CPE-k, ismert CVE-k, címkék) – a célpontot nem érinti.
        Csak a nem üres választ tároljuk (`idb`); 404 = a Shodan nem lát semmit."""
        sem = asyncio.Semaphore(2)
        async with httpx.AsyncClient(headers={"User-Agent": "domain-recon"}, timeout=10) as client:
            async def one(ip: str):
                async with sem:
                    self._check()
                    try:
                        r = await client.get(f"https://internetdb.shodan.io/{ip}")
                        if r.status_code == 200:
                            d = r.json()
                            cache.setdefault(ip, {"ip": ip})["idb"] = {
                                k: d.get(k) or [] for k in ("ports", "cpes", "vulns", "tags", "hostnames")}
                    except Exception:  # noqa: BLE001 – passzív kiegészítés, hiba esetén kimarad
                        pass
                    await asyncio.sleep(0.5)
            await asyncio.gather(*(one(ip) for ip in ips))

    async def _mark_takeover(self, resolved: dict[str, dict], wildcard: set):
        """Passzív (DNS-alapú) takeover-értékelés szolgáltatónkénti szabállyal (`app/takeover.py`)."""
        for h, info in resolved.items():
            t = await takeover.assess_cname(info.get("cname"), info)
            if t:
                info["takeover"] = t
                rec = {k: v for k, v in info.items()}
                rec.update(alive=bool(info["ips"]), ports=info.get("ports", []), scanned=False)
                self.db.upsert_host(self.id, h, rec)

    # ============================ AKTÍV ============================
    async def run_active(self, hosts: list[str] | None = None, ip_allowed=None):
        """Aktív fázis. `hosts` = csak ezekre (None = az egész leltár); `ip_allowed(ip, host_dict) -> bool`
        további IP-szűrő a portscanhez (AI Recon: CDN/felhő-IP kihagyása)."""
        only = set(hosts) if hosts is not None else None
        self.db.set_status(self.id, "done", active_status="running")   # a passzív kész marad; az aktív külön állapot
        self.db.set_active_progress(self.id, "scan", 0, 0)
        self._register()
        try:
            inv = {h["host"]: h for h in self.db.hosts(self.id)}
            # tartalom-diffhez: az előző lezárt KLASSZIKUS (nem AI Recon) vizsgálat hostjai, hash-ükkel
            prev_scan = self.db.latest_classic_scan(self.domain, contentdiff.MAX_AGE_DAYS * 86400)
            prev_hosts = ({h["host"]: h for h in self.db.hosts(prev_scan["id"])}
                          if prev_scan and prev_scan["id"] != self.id else {})
            ok = lambda ip, d: scannable(ip, self.allow_private) and (ip_allowed is None or ip_allowed(ip, d))  # noqa: E731
            # CDN/felhő-IP (ip_allowed elutasítja): nincs portszken (más ügyfeleké is), de a host saját nevére
            # (SNI/Host) a szabványos webportok (EDGE_PORTS) mérhetők – így a TLS/PQ/CVE nem marad ki.
            edge_ok = lambda ip, d: ip_allowed is not None and scannable(ip, self.allow_private) and not ip_allowed(ip, d)  # noqa: E731
            targets = [(h, d) for h, d in inv.items()
                       if (only is None or h in only)
                       and any(ok(ip, d) or edge_ok(ip, d) for ip in d.get("ips", []))]
            total = len(targets)
            self.db.set_active_progress(self.id, "scan", 0, total)
            sem = asyncio.Semaphore(self.hc)
            done = 0
            async with pin.pinned_client(lambda ip: scannable(ip, self.allow_private), headers={"User-Agent": UA},
                                            follow_redirects=False, verify=False) as client:

                async def one(host: str, d: dict):
                    nonlocal done
                    async with sem:
                        self._check()
                        ips = [ip for ip in d.get("ips", []) if ok(ip, d)]
                        edge = False
                        if not ips:
                            ips = [ip for ip in d.get("ips", []) if edge_ok(ip, d)][:1]
                            edge = bool(ips)
                        if not self.do_ports:
                            ports_out = []
                        elif edge:
                            ports_out = await self._scan_host(host, ips, only_ports=EDGE_PORTS)
                        else:
                            ports_out = await self._scan_host(host, ips)
                        d["edge_scan"] = edge
                        d["ports"] = ports_out
                        d["scanned"] = True
                        d["tech"] = sorted({t for p in ports_out for t in p.get("tech", [])})
                        d["exposed_flags"] = self._exposed_flags(ports_out)
                        if ports_out and ips:
                            # a további (GET-es) ellenőrzés oda megy, ahol a szkenner nyitott portot talált
                            first = ports_out[0].get("ip") or ips[0]
                            try:
                                d["vuln"] = await vulncheck.exposed_checks(
                                    client, host, first, [p["port"] for p in ports_out], timeout=self.ftimeout)
                            except Exception:  # noqa: BLE001
                                d["vuln"] = []
                            web = vulncheck._web_scheme_for([p["port"] for p in ports_out])
                            if web:
                                base = f"{web[0]}://{host}" if web[1] in (80, 443) else f"{web[0]}://{host}:{web[1]}"
                                d["favicon"] = await favicon.fetch(client, base, self.ftimeout)
                                web_port = next((p for p in ports_out if p["port"] == web[1]), None)
                                whttp = (web_port or {}).get("http") or {}
                                if whttp.get("content_hash"):
                                    d["content_hash"], d["content_len"] = whttp["content_hash"], whttp["content_len"]
                                    prev = prev_hosts.get(host)
                                    if prev and prev.get("content_hash") and prev["content_hash"] != whttp["content_hash"]:
                                        d["content_diff"] = contentdiff.diff_finding(prev.get("content_len"), whttp["content_len"])
                            # app-higiénia (OIDC-metaadat + security-fejlécek/cookie + opc. open-redirect)
                            try:
                                extra = await oidccheck.app_findings(
                                    client, host, first, [p["port"] for p in ports_out], timeout=self.ftimeout)
                                if extra:
                                    d.setdefault("vuln", []).extend(extra)
                            except Exception:  # noqa: BLE001
                                pass
                            # kvantum-reziliencia minden nyitott TLS-portra (max PQ_MAX_PORTS). Az első
                            # (443 előnyben) a d["pq"], a többi a d["pq"]["others"] listába kerül.
                            port_ip = {p["port"]: p.get("ip") or first for p in ports_out}
                            tls_open = sorted({p["port"] for p in ports_out
                                              if p["port"] in TLS_PORTS or p["port"] in pqscan.STARTTLS_PORTS
                                              or pqscan.is_ssh_port(p)},
                                              key=lambda x: (x != 443, x))[:PQ_MAX_PORTS]
                            res_pq = []
                            for tp in tls_open:
                                async with self._gsem:
                                    try:
                                        r_pq = await pqscan.assess_port(host, port_ip[tp], tp, ports_out, timeout=self.ftimeout)
                                        if r_pq:
                                            res_pq.append(r_pq)
                                    except Exception:  # noqa: BLE001
                                        pass
                            if res_pq:
                                d["pq"] = res_pq[0]
                                if len(res_pq) > 1:
                                    d["pq"]["others"] = res_pq[1:]
                            # TLS-posture (protokoll, cipher, tanúsítvány, HSTS, OCSP) ugyanazokon a TLS-portokon
                            if os.environ.get("RECON_TLS_POSTURE", "1") != "0":
                                pmap = {p["port"]: p for p in ports_out}
                                res_tls = []
                                for tp in [x for x in tls_open if not (
                                        pqscan.is_ssh_port(pmap[x]) and x not in pqscan.STARTTLS_PORTS
                                        and x not in pqscan.TLS_PORTS_HINT)][:TLS_MAX_PORTS]:
                                    try:
                                        r_tls = await asyncio.wait_for(tlsposture.assess(
                                            host, port_ip[tp], tp, http=tp in TLS_PORTS and tp not in (465, 993, 995, 636, 990),
                                            starttls=pqscan.STARTTLS_PORTS.get(tp), timeout=self.ftimeout,
                                            sem=self._gsem), timeout=self.ftimeout * 6)
                                    except Exception:  # noqa: BLE001
                                        r_tls = None
                                    if r_tls:
                                        res_tls.append(r_tls)
                                        d.setdefault("vuln", []).extend(r_tls.get("findings") or [])
                                if res_tls:
                                    d["tls"] = tlsposture.host_summary(res_tls)
                        await self._confirm_takeover(client, host, d)
                        sans = sorted({s.lower().lstrip("*.") for p in ports_out
                                       for s in (p.get("tls", {}) or {}).get("sans", [])
                                       if s.lower().lstrip("*.").endswith(self.domain)})
                        if sans:
                            d["tls_sans"] = sans
                        self.db.update_host_fields(self.id, host, {k: d[k] for k in _ACTIVE_FIELDS if k in d})
                        if self.hdelay:
                            await asyncio.sleep(self.hdelay)
                    done += 1
                    self.db.set_active_progress(self.id, "scan", done, total)
                    self.db.set_counts(self.id, self.db.get_scan(self.id)["n_hosts"],
                                       self.db.get_scan(self.id)["n_live"],
                                       sum(len(x.get("ports", [])) for x in self.db.hosts(self.id)))

                await asyncio.gather(*(one(h, d) for h, d in targets))

                # tanúsítvány-újrahasznosítás: ugyanaz az ujjlenyomat hány hoston szerepel (az egész leltárban)
                try:
                    for hn, tl in tlsposture.apply_reuse(self.db.hosts(self.id)).items():
                        self.db.update_host_fields(self.id, hn, {"tls": tl})
                except Exception:  # noqa: BLE001
                    pass

                # opcionális DNS-brute (aktív: nagy volumen) – csak egyetlen domain célpontnál értelmes
                if self.brute and self.target_kind == "domain" and only is None:
                    await self._brute(client)
            self.db.set_active_progress(self.id, "done", 1, 1)
            self.db.set_status(self.id, "done", active_status="done")
        except Cancelled:
            self.db.set_status(self.id, "done", active_status="canceled")
        except Exception as e:  # noqa: BLE001
            self.db.set_status(self.id, "done", active_status="error", error=f"{e.__class__.__name__}: {e}"[:300])
        finally:
            self._unregister()

    async def _scan_host(self, host: str, ips: list[str], only_ports: tuple[int, ...] | None = None) -> list[dict]:
        """A host MINDEN (legfeljebb MAX_SCAN_IPS) címét szkenneli, IPv4-et és IPv6-ot vegyesen (régen csak ips[0]-t,
        így a második A-rekord vagy az AAAA kimaradt). Portonként egy sor: az ujjlenyomat az első olyan címről jön,
        ahol nyitott; az `ip` mező ezt, az `ips` az összes ilyen címet mutatja."""
        ips = scan_ips(ips)
        if not ips:
            return []
        where: dict[int, list[str]] = {}
        for ip in ips:
            for p in (await self._edge_ports_of(ip, only_ports) if only_ports else await self._ports_of(ip)):
                where.setdefault(p, []).append(ip)
        out: list[dict] = []
        fsem = asyncio.Semaphore(min(self.pc, 6))

        async def one(p: int):
            async with fsem, self._gsem:
                self._check()
                ip = where[p][0]
                info = await fp.fingerprint(host, ip, p, timeout=self.ftimeout)
                info["name"] = svc(p)
                info["expected"] = p in EXPECTED_WEB
                info["tech"] = (info.get("http") or {}).get("tech", [])
                info["ip"] = ip
                if len(where[p]) > 1:
                    info["ips"] = where[p]
                out.append(info)

        await asyncio.gather(*(one(p) for p in where))
        out.sort(key=lambda x: x["port"])
        return out

    async def _ports_of(self, ip: str) -> list[int]:
        """Egy IP-t egyszer szkennel akkor is, ha több host osztozik rajta és egyszerre kérik: az első kérés
        elindítja a feladatot, a többi ugyanarra vár (a gyorsítótár a kész eredmény előtt is létezik)."""
        fut = self._ip_ports.get(ip)
        if fut is None:
            fut = self._ip_ports[ip] = asyncio.ensure_future(self._scan_ip(ip))
        return await asyncio.shield(fut)

    async def _edge_ports_of(self, ip: str, ports: tuple[int, ...]) -> list[int]:
        """CDN/felhő-IP: csak a megadott (web)portok, IP-nként egyszer (sok host osztozik egy edge-IP-n)."""
        key = (ip, ports)
        fut = self._ip_edge.get(key)
        if fut is None:
            async def check() -> list[int]:
                found = []
                for port in ports:
                    async with self._gsem:
                        self._check()
                        ok, _ = await nc.tcp_check(ip, port, self.ptimeout)
                    if ok:
                        found.append(port)
                return found
            fut = self._ip_edge[key] = asyncio.ensure_future(check())
        return await asyncio.shield(fut)

    async def _scan_ip(self, ip: str) -> list[int]:
        """Korlátos munkasor: legfeljebb `pc` dolgozó húz a portlistából (régen portonként egy task: full = 65 535)."""
        found: list[int] = []
        it = iter(self.profile)

        async def worker():
            for port in it:                       # a közös iterátor szálbiztos egy eseményhurkon belül
                async with self._gsem:
                    self._check()
                    ok, _ = await nc.tcp_check(ip, port, self.ptimeout)
                if ok:
                    found.append(port)

        n = max(1, min(self.pc, len(self.profile)))
        await asyncio.gather(*(worker() for _ in range(n)))
        return sorted(found)

    def _exposed_flags(self, ports_out: list[dict]) -> list[str]:
        """Kockázatos kitett szolgáltatások egyszerű jelzése (a 80/443 várt)."""
        risky = {3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch",
                 11211: "Memcached", 3389: "RDP", 23: "Telnet", 445: "SMB", 5900: "VNC", 2375: "Docker API",
                 9300: "ES-transport", 5601: "Kibana", 15672: "RabbitMQ", 2379: "etcd", 1433: "MSSQL",
                 10250: "Kubelet", 10255: "Kubelet (read-only)"}
        flags = []
        for p in ports_out:
            if p["port"] in risky:
                flags.append(f"{risky[p['port']]} ({p['port']}) kitett"
                             + (" – nem válaszol, ellenőrizendő" if p.get("silent") else ""))
        return flags

    async def _confirm_takeover(self, client, host: str, d: dict):
        """Aktív megerősítés: GET a hosztra, a válasz a szolgáltató hibaoldalával vet össze (`takeover.classify`)."""
        t = d.get("takeover")
        if not t or not t.get("service"):
            return
        rule = takeover.rule_for(t.get("cname"))
        if not rule:
            return
        http = None
        try:
            for scheme in ("https", "http"):
                r = await client.get(f"{scheme}://{host}/", timeout=8)
                http = {"status": r.status_code, "body": r.text[:20000]}
                if any(p.lower() in http["body"].lower() for p in rule["fp"]):
                    break
        except Exception:  # noqa: BLE001
            pass
        nx = await takeover.target_nxdomain(t["cname"])
        status, ev = takeover.classify(rule, nx, http)
        d["takeover"] = takeover.verdict_dict(rule, t["cname"], status, ev, dangling=bool(t.get("dangling")) or bool(nx))

    async def api_inventory(self, hosts: list[str] | None = None) -> dict:
        """API-leltár (`app/apiinv.py`): az élő hostok nyilvános API-felülete, csak GET (SSRF-védett kliens)."""
        only = set(hosts) if hosts is not None else None
        inv = [h for h in self.db.hosts(self.id) if only is None or h["host"] in only]
        async with pin.pinned_client(lambda ip: scannable(ip, self.allow_private), headers={"User-Agent": UA},
                                     follow_redirects=False, verify=False) as client:
            return await apiinv.collect(client, inv, timeout=self.ftimeout, sem=asyncio.Semaphore(max(self.hc, LIGHT_HOSTS)))

    async def supply_chain(self, hosts: list[str] | None = None) -> dict:
        """Ellátási lánc térkép (`app/supply.py`): hostonként a főoldal (≤2 GET, SSRF-védett kliens), a külső hostnevekre
        csak DNS + RDAP. A host `supply` mezőjébe ír (csak azt), és az összesítést adja vissza (rows = leletes hostok)."""
        only = set(hosts) if hosts is not None else None
        cap = int(os.getenv("RECON_SUPPLY_MAX_HOSTS", str(supply.MAX_HOSTS)))
        inv = [h for h in self.db.hosts(self.id) if only is None or h["host"] in only]
        if only is None:
            inv = [h for h in inv if h.get("alive")][:cap]
        async with pin.pinned_client(lambda ip: scannable(ip, self.allow_private), headers={"User-Agent": UA},
                                     follow_redirects=False, verify=False) as client:
            summ, per = await supply.collect(client, inv, timeout=self.ftimeout,
                                             sem=asyncio.Semaphore(max(self.hc, LIGHT_HOSTS)))
        for h, rec in per.items():
            self.db.update_host_fields(self.id, h, {"supply": rec})
        rows = [{"host": h, "third_parties": len(r["third_parties"]), "sri": r["sri"], "libs": [f"{x['name']} {x['version']}" for x in r["libs"]],
                 "unowned": r["unowned"], "csp_weak": r["csp"]["weak"] if r.get("csp") else [],
                 "findings": [{"id": f["id"], "severity": f["severity"], "title": f["title_en"]} for f in r["findings"]],
                 "lib_cves": len(r["cve"])} for h, r in per.items() if r.get("status") == "ok"]
        rows.sort(key=lambda r: (min((supply.SEV_RANK[f["severity"]] for f in r["findings"]), default=9), -r["third_parties"], r["host"]))
        return {**summ, "hosts": rows}

    async def mobile_apps(self, keywords: list[str] | None = None, domain: str | None = None) -> dict:
        """Mobilalkalmazás-leltár (`app/mobileapps.py`), csak passzív: a hatókörbeli domainek well-known fájljai
        (SSRF-védett kliens) + az Apple iTunes API. APK/IPA nem töltődik le."""
        base = extdisc._base(domain or self.domain)
        brand = base.split(".")[0]
        hosts = [h["host"] for h in self.db.hosts(self.id) if h.get("alive") and extdisc._base(h["host"]) == base]
        doms = [base, "www." + base] + sorted(hosts, key=lambda x: (x.count("."), x))
        async with pin.pinned_client(lambda ip: scannable(ip, self.allow_private), headers={"User-Agent": UA},
                                     follow_redirects=False, verify=False) as client, \
                httpx.AsyncClient(headers={"User-Agent": UA}, follow_redirects=False) as itunes:
            return await mobileapps.collect(client, itunes, doms, [brand] + list(keywords or []), keywords, timeout=self.ftimeout)

    async def kemtrail_scan(self, hosts: list[str] | None = None) -> dict:
        """Opcionális mély PQ mód: a `kemtrail` futtatható (PATH / RECON_KEMTRAIL) az aktív fázisban nyitottnak talált
        TLS-portokon; az eredmény a host `kemtrail` mezőjébe kerül a `pq` mellé. Nélküle: available=False."""
        if not kemtrail.available():
            return {"available": False, "scanned": 0, "results": {}}
        only = set(hosts) if hosts is not None else None
        tg: dict[str, str] = {}                       # "host:port" -> leltárhost
        for h in self.db.hosts(self.id):
            if only is not None and h["host"] not in only:
                continue
            ps = sorted({p["port"] for p in (h.get("ports") or [])
                         if p.get("port") in TLS_PORTS or p.get("port") in pqscan.STARTTLS_PORTS}, key=lambda x: (x != 443, x))
            for port in ps[:PQ_MAX_PORTS]:
                a = kemtrail.target_arg(h["host"], port)
                if a and len(tg) < kemtrail.MAX_TARGETS:
                    tg[a] = h["host"]
        res = await kemtrail.run(list(tg))
        per: dict[str, list] = {}
        for k, rec in res["results"].items():
            if k in tg:
                per.setdefault(tg[k], []).append(rec)
        for h, recs in per.items():
            self.db.update_host_fields(self.id, h, {"kemtrail": {"ports": recs}})
        return {"available": res["available"], "scanned": len(tg), "hosts_with_result": len(per), "results": res["results"],
                **({"error": res["error"]} if res.get("error") else {}),
                "note": "KEMtrail (Nextron-Labs, Apache-2.0) külső eszköz; a leletei a saját PQ-mérés mellett értelmezendők. / External tool."}

    async def verify_takeover(self, hosts: list[str]) -> list[dict]:
        """Önálló takeover-ellenőrzés a megadott hostokra (AI Recon `takeover_verify`): DNS + egy GET a hosztra.
        Csak a CNAME-ja alapján ismert szolgáltatójú hostot értékel; az eredmény a host `takeover` mezőjébe is megy."""
        inv = {h["host"]: h for h in self.db.hosts(self.id)}
        out: list[dict] = []
        async with pin.pinned_client(lambda ip: scannable(ip, self.allow_private), headers={"User-Agent": UA},
                                     follow_redirects=False, verify=False) as client:
            for h in hosts:
                self._check()
                d = inv.get(h)
                if not d:
                    continue
                if not (d.get("takeover") or {}).get("service"):
                    t = await takeover.assess_cname(d.get("cname"), d)
                    if not t:
                        out.append({"host": h, "cname": d.get("cname"), "status": "no_known_provider"})
                        continue
                    d["takeover"] = t
                await self._confirm_takeover(client, h, d)
                self.db.update_host_fields(self.id, h, {"takeover": d["takeover"]})
                out.append({"host": h, **{k: d["takeover"].get(k) for k in ("service", "cname", "status", "evidence", "claim")}})
        return out

    async def _brute(self, client):
        self.db.set_active_progress(self.id, "brute", 0, len(COMMON_PREFIXES))
        wildcard = set(self.db.get_scan(self.id).get("wildcard") or [])
        sem = asyncio.Semaphore(32)
        done = 0
        new_hosts: dict[str, dict] = {}

        async def one(pfx: str):
            nonlocal done
            h = f"{pfx}.{self.domain}"
            async with sem:
                self._check()
                info = await self._resolve(h)
            done += 1
            if done % 10 == 0:
                self.db.set_active_progress(self.id, "brute", done, len(COMMON_PREFIXES))
            if info and info["ips"] and not set(info["ips"]).issubset(wildcard):
                if h not in {x["host"] for x in self.db.hosts(self.id)}:
                    new_hosts[h] = {**info, "alive": True, "wildcard": False, "ports": [],
                                    "scanned": False, "source_brute": True}

        await asyncio.gather(*(one(p) for p in COMMON_PREFIXES))
        for h, rec in new_hosts.items():
            self.db.upsert_host(self.id, h, rec)

    # ============================ CVE (külön indítható) ============================
    async def run_cve(self, hosts: list[str] | None = None):
        """Önálló fázis: az élő hostokon könnyű HTTP-fejléc-lekérés → termék+verzió → ismert kritikus CVE.
        Verzió-alapú, NEM kihasználás (GET-only, fejléc). Nem igényli az aktív portscant."""
        self.db.set_status(self.id, "done", cve_status="running")   # a passzív/aktív állapot marad
        self.db.set_cve_progress(self.id, "cve", 0, 0)
        self._register()
        try:
            only = set(hosts) if hosts is not None else None
            inv = {h["host"]: h for h in self.db.hosts(self.id)}
            targets = [(h, d) for h, d in inv.items() if d.get("alive") and (only is None or h in only)]
            total = len(targets)
            self.db.set_cve_progress(self.id, "cve", 0, total)
            sem = asyncio.Semaphore(max(self.hc, LIGHT_HOSTS))
            found: dict[str, list] = {}
            done = 0
            async with pin.pinned_client(lambda ip: scannable(ip, self.allow_private), headers={"User-Agent": UA},
                                            follow_redirects=False, verify=False) as client:

                async def one(host: str, d: dict):
                    nonlocal done
                    async with sem, self._gsem:
                        self._check()
                        findings = await self._cve_host(client, host, d)
                    d["cve"] = findings
                    self.db.update_host_fields(self.id, host, {"cve": findings})
                    found[host] = findings
                    done += 1
                    self.db.set_cve_progress(self.id, "cve", done, total)

                await asyncio.gather(*(one(h, d) for h, d in targets))
            await self._intel("cve", found)
            self.db.set_cve_progress(self.id, "done", 1, 1)
            self.db.set_status(self.id, "done", cve_status="done")
        except Cancelled:
            self.db.set_status(self.id, "done", cve_status="canceled")
        except Exception as e:  # noqa: BLE001
            self.db.set_status(self.id, "done", cve_status="error", error=f"{e.__class__.__name__}: {e}"[:300])
        finally:
            self._unregister()

    async def _intel(self, field: str, found: dict[str, list]) -> None:
        """KEV + EPSS a fázis CVE-s találataira (csak a CVE-azonosító megy ki); hiba esetén kimarad."""
        flat = [f for fs in found.values() for f in fs]
        if not flat:
            return
        try:
            await cveintel.enrich(flat)
        except Exception:  # noqa: BLE001
            return
        for host, fs in found.items():
            if fs:
                self.db.update_host_fields(self.id, host, {field: fs})

    def _optin(self) -> None:
        """Az aktív DNS- és UDP-próbák jogilag érzékenyek: csak kifejezett opt-in (`dns_udp_probes`) mellett futnak."""
        if not self.opts.get("dns_udp_probes"):
            raise PermissionError("opt-in required: enable dns_udp_probes (written authorization needed)")

    def _probe_hosts(self, hosts: list[str] | None) -> list[dict]:
        """A próbákra jogosult leltár-hostok: klasszikus vizsgálatban az egész leltár, AI Reconban a hívó által átadott
        (ACTIVE hatókörű) lista. CDN / nagy felhő IP-re nem megy próba."""
        from .airecon.scope import ip_class
        only = set(hosts) if hosts is not None else None
        out = []
        for h in self.db.hosts(self.id):
            if only is not None and h["host"] not in only:
                continue
            ips = [ip for ip in h.get("ips") or [] if scannable(ip, self.allow_private) and ip_class(ip, h) is None]
            if ips:
                out.append({**h, "ips": ips})
        return out

    async def dns_active(self, domains: list[str] | None = None, hosts: list[str] | None = None) -> dict:
        """Aktív DNS-ellenőrzések (`app/dnsactive.py`): AXFR, DNSSEC-tagadás típusa, nyílt rekurzió. Opt-in nélkül nem fut.
        domains: jogosult regisztrált domainek (alap: a vizsgálat domainjei); hosts: a hatókörben lévő hostnevek."""
        self._optin()
        if domains is None:
            base = self.target_hosts if self.target_kind == "hostlist" else [] if self.target_kind == "ip" else [self.domain]
            domains = sorted({registrable(d) for d in base if d})
        inv = self._probe_hosts(hosts)
        extra = [(h["host"], ip) for h in inv if any(p.get("port") == 53 for p in h.get("ports") or []) for ip in h["ips"]]
        return await dnsactive.collect(domains[:10], {h["host"] for h in inv}, extra[:20],
                                       ip_ok=lambda ip: scannable(ip, self.allow_private))

    async def udp_probe(self, hosts: list[str] | None = None) -> dict:
        """UDP-próbák (`app/udpscan.py`): IKEv2 (+ poszt-kvantum állapot), DNS, NTP. Opt-in nélkül nem fut."""
        self._optin()
        cap = int(os.getenv("RECON_UDP_MAX_IPS", str(udpscan.MAX_IPS)))
        tg: dict[str, list[str]] = {}
        for h in self._probe_hosts(hosts):
            for ip in h["ips"]:
                tg.setdefault(ip, []).append(h["host"])
        return await udpscan.collect(dict(list(tg.items())[:cap]))

    EXT_KINDS = ("cloud", "code", "related", "brandefense", "edge", "api", "supply", "routing", "mobile", "kemtrail", "dnsactive", "udp")

    async def run_ext(self, kind: str, keywords: list[str] | None = None, domain: str | None = None) -> dict | None:
        """Bővített felderítés: cloud (felhő-tárhelyek) / code (GitHub-kódkeresés) / related (kapcsolódó domainek).
        Az eredmény a scans.ext[kind]-be kerül; a függvény vissza is adja (az AI Recon eszközeinek)."""
        base = extdisc._base(domain or self.domain)
        brand = base.split(".")[0]
        self.db.set_ext(self.id, kind, {"status": "running", "started": int(time.time())})
        try:
            if kind == "cloud":
                kws = [brand] + [k for k in (keywords or []) if k and k.lower() != brand]
                res = await extdisc.cloud_buckets(kws[:5])
            elif kind == "code":
                res = await extdisc.code_search(base, brand)
            elif kind == "related":
                res = await extdisc.related_domains(base, self.db.hosts(self.id))
            elif kind == "edge":
                # nincs új kérés: a leltár adataiból (CNAME, ASN, fejléc) – a jelöltek csak review-jelzések
                res = edge.analyze(self.db.hosts(self.id), base)
            elif kind == "api":
                res = await self.api_inventory()
            elif kind == "supply":
                res = await self.supply_chain()
                res["hosts"] = res["hosts"][:80]
            elif kind == "routing":
                # RPKI/BGP (RIPEstat, kulcs nélkül): a leltár nyilvános IP-i; hiba esetén unknown, nem találat
                res = await routing.analyze(self.db.hosts(self.id))
            elif kind == "mobile":
                res = await self.mobile_apps(keywords, domain)
            elif kind == "kemtrail":
                res = await self.kemtrail_scan()
                if not res["available"]:
                    res["error"] = "kemtrail not available"
                else:
                    res.pop("results", None)         # a részletek a hostok `kemtrail` mezőjében vannak
            elif kind == "dnsactive":
                res = await self.dns_active()
            elif kind == "udp":
                res = await self.udp_probe()
            elif kind == "brandefense":
                # csak az eszközlista hostjai kerülnek a leltárba; az incidensekből csak darabszám marad
                res = await brandefense.collect(base)
                if "error" not in res:
                    add = await self.add_hosts([h["host"] for h in res["hosts"]], extra={"found_by": "brandefense"})
                    added = set(add["added"])
                    why = {x["target"]: x["reason"] for x in add["skipped"]}
                    for h in res["hosts"]:
                        r = why.get(h["host"], "")
                        h["state"] = ("added" if h["host"] in added else "no-dns" if r == "does not resolve"
                                      else "limit" if r.startswith("host limit") else "known")
                    res["added"] = len(added)
            else:
                raise ValueError(f"unknown kind {kind}")
            st = "error" if "error" in res else "done"
            self.db.set_ext(self.id, kind, {"status": st, "finished": int(time.time()), **({"error": res["error"]} if st == "error" else {"result": res})})
            return res
        except Exception as e:  # noqa: BLE001
            self.db.set_ext(self.id, kind, {"status": "error", "error": f"{e.__class__.__name__}: {e}"[:200]})
            return {"error": f"{e.__class__.__name__}: {e}"[:200]}

    async def run_lookalike(self, base: str | None = None):
        """Megtévesztő domainek (csak DNS) a scan domainjére → scans.lookalike."""
        base = (base or self.domain).lower()
        parts = base.split(".")
        if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "gov", "ac"):
            base = ".".join(parts[-3:])                     # pl. example.co.uk
        elif len(parts) > 2:
            base = ".".join(parts[-2:])
        self.db.set_lookalike(self.id, None, "running", 0, 0)
        self._register()
        try:
            res = await lookalike.scan(base, progress=lambda d, t: self.db.set_lookalike(self.id, None, "running", d, t))
            res["finished"] = int(time.time())
            self.db.set_lookalike(self.id, res, "done", res["tried"], res["tried"])
            return res
        except Exception as e:  # noqa: BLE001
            self.db.set_lookalike(self.id, {"domain": base, "error": f"{e.__class__.__name__}: {e}"[:200]}, "error")
            return None
        finally:
            self._unregister()

    async def _cve_host(self, client, host: str, d: dict | None = None) -> list[dict]:
        powered, server = "", ""
        for scheme in ("https", "http"):
            try:
                r = await client.get(f"{scheme}://{host}/", timeout=self.ftimeout)
                server = r.headers.get("server", "") or server
                powered = r.headers.get("x-powered-by", "") or powered
                if server or powered:
                    break
            except Exception:  # noqa: BLE001
                continue
        prods: list = []                                         # felismert (vendor, product, version) a vulndb-hez
        findings = cvescan.version_cves(server, powered, prods)        # A) verzió-alapú
        try:
            findings += await cvescan.fingerprint_cves(client, host, prods=prods)   # B) ujjlenyomat-alapú
        except Exception:  # noqa: BLE001
            pass
        try:
            findings += cvescan.banner_cves((d or {}).get("ports") or [], prods)   # C) nem-webes banner-alapú
        except Exception:  # noqa: BLE001
            pass
        # helyi vulndb-illesztés (hálózat nélkül); vulndb nélkül a kézi leletek maradnak
        return await asyncio.to_thread(cvescan.combine, findings, prods)

    async def run_svc(self, hosts: list[str] | None = None):
        """Önálló fázis: az élő hostokon kitett AI / low-code és monitoring eszközök felismerése
        (Flowise, Langflow, n8n, Open WebUI, Ollama, Grafana, Cacti, …) → termék + verzió + auth-állapot
        + ismert sebezhető verzió. GET-only, NEM kihasználás; nem igényli az aktív portscant."""
        self.db.set_status(self.id, "done", svc_status="running")   # a passzív/aktív/CVE állapot marad
        self.db.set_svc_progress(self.id, "svc", 0, 0)
        self._register()
        try:
            only = set(hosts) if hosts is not None else None
            inv = {h["host"]: h for h in self.db.hosts(self.id)}
            targets = [(h, d) for h, d in inv.items() if d.get("alive") and (only is None or h in only)]
            total = len(targets)
            self.db.set_svc_progress(self.id, "svc", 0, total)
            sem = asyncio.Semaphore(max(self.hc, LIGHT_HOSTS))
            found: dict[str, list] = {}
            done = 0
            async with pin.pinned_client(lambda ip: scannable(ip, self.allow_private), headers={"User-Agent": UA},
                                            follow_redirects=False, verify=False) as client:

                async def one(host: str, d: dict):
                    nonlocal done
                    async with sem, self._gsem:
                        self._check()
                        findings = await self._svc_host(client, host, d)
                    d["svc"] = findings
                    self.db.update_host_fields(self.id, host, {"svc": findings})
                    found[host] = findings
                    done += 1
                    self.db.set_svc_progress(self.id, "svc", done, total)

                await asyncio.gather(*(one(h, d) for h, d in targets))
            await self._intel("svc", found)
            self.db.set_svc_progress(self.id, "done", 1, 1)
            self.db.set_status(self.id, "done", svc_status="done")
        except Cancelled:
            self.db.set_status(self.id, "done", svc_status="canceled")
        except Exception as e:  # noqa: BLE001
            self.db.set_status(self.id, "done", svc_status="error", error=f"{e.__class__.__name__}: {e}"[:300])
        finally:
            self._unregister()

    async def _svc_host(self, client, host: str, d: dict) -> list[dict]:
        open_ports = [p.get("port") for p in (d.get("ports") or []) if p.get("port")]
        # Portscan nélkül is nézzük a szokásos web-portokat, hogy a reverse proxy mögötti telepítések is meglegyenek.
        for p in (443, 80):
            if p not in open_ports:
                open_ports.append(p)
        ips = d.get("ips") or [i.get("ip") for i in (d.get("ips_info") or []) if i.get("ip")]
        # oda kérdezünk, ahol a portscan nyitott portot talált (több IP-s hostnál nem feltétlenül az első cím)
        ip = next((p["ip"] for p in d.get("ports") or [] if p.get("ip")), ips[0] if ips else "")
        try:
            return await probe_services.probe_host(client, host, ip, open_ports, timeout=self.ftimeout)
        except Exception:  # noqa: BLE001
            return []


    async def run_disco(self, hosts: list[str] | None = None):
        """Content discovery: az élő hostokon célzott, szolgáltatás-tudatos útfelderítés (GET-only, alap-404-tudatos).
        A találatok a host `disco` mezőjébe és – a többi fázissal egységesen – a vuln-megjelenítőbe kerülnek."""
        self.db.set_status(self.id, "done", disco_status="running")
        self.db.set_disco_progress(self.id, "disco", 0, 0)
        self._register()
        try:
            only = set(hosts) if hosts is not None else None
            inv = {h["host"]: h for h in self.db.hosts(self.id)}
            targets = [(h, d) for h, d in inv.items() if d.get("alive") and (only is None or h in only)]
            cap = int(os.getenv("RECON_DISCO_MAX_HOSTS", "80"))
            if only is None and len(targets) > cap:
                targets = targets[:cap]
            total = len(targets)
            self.db.set_disco_progress(self.id, "disco", 0, total)
            sem = asyncio.Semaphore(max(self.hc, LIGHT_HOSTS))
            done = 0
            async with pin.pinned_client(lambda ip: scannable(ip, self.allow_private), headers={"User-Agent": UA},
                                            follow_redirects=False, verify=False) as client:

                async def one(host: str, d: dict):
                    nonlocal done
                    async with sem, self._gsem:
                        self._check()
                        try:
                            findings = await discovery.discover_host(client, {**d, "host": host}, timeout=self.ftimeout)
                        except Cancelled:
                            raise
                        except Exception:  # noqa: BLE001
                            findings = []
                    d["disco"] = findings
                    self.db.update_host_fields(self.id, host, {"disco": findings})
                    done += 1
                    self.db.set_disco_progress(self.id, "disco", done, total)

                await asyncio.gather(*(one(h, d) for h, d in targets))
            self.db.set_disco_progress(self.id, "done", 1, 1)
            self.db.set_status(self.id, "done", disco_status="done")
        except Cancelled:
            self.db.set_status(self.id, "done", disco_status="canceled")
        except Exception as e:  # noqa: BLE001
            self.db.set_status(self.id, "done", disco_status="error", error=f"{e.__class__.__name__}: {e}"[:300])
        finally:
            self._unregister()

    async def run_seo(self, full: list[str], quick: list[str]):
        """Önálló fázis: SEO / AI-láthatóság a kiválasztott webhelyeken (teljes audit) és a többi jelöltön
        (gyors átfutás). Domain-szintű eredmény a scans.seo JSON-ban. GET-only, kíméletes, saját UA."""
        self.db.set_status(self.id, "done", seo_status="running")
        total = len(full) + len(quick)
        self.db.set_seo_progress(self.id, "seo", 0, total)
        self._register()
        result = {"started": int(time.time()), "sites": [], "quick": [], "ua": seocheck.UA}
        try:
            allow = lambda ip: scannable(ip, self.allow_private)   # noqa: E731
            done = 0
            limits = httpx.Limits(max_connections=4, max_keepalive_connections=2)
            async with pin.pinned_client(allow, timeout=seocheck.TIMEOUT, verify=True, limits=limits) as client:
                for url in full:
                    self._check()
                    fx = seocheck._Fetcher(client, allow)
                    try:
                        res = await seocheck.audit_site(
                            fx, url, progress=lambda st: self.db.set_seo_progress(self.id, f"seo:{st}", done, total))
                    except seocheck_errors as e:
                        res = {"url": url, "mode": "full", "error": f"{e.__class__.__name__}: {e}"[:200],
                               "findings": [], "facts": {}}
                    result["sites"].append(res)
                    done += 1
                    self.db.set_seo(self.id, result)
                    self.db.set_seo_progress(self.id, "seo", done, total)
                for url in quick:
                    self._check()
                    fx = seocheck._Fetcher(client, allow)
                    try:
                        res = await seocheck.quick_site(fx, url)
                    except seocheck_errors as e:
                        res = {"url": url, "mode": "quick", "error": f"{e.__class__.__name__}: {e}"[:200],
                               "findings": [], "facts": {}}
                    result["quick"].append(res)
                    done += 1
                    self.db.set_seo_progress(self.id, "seo:quick", done, total)
            result["finished"] = int(time.time())
            self.db.set_seo(self.id, result)
            self.db.set_seo_progress(self.id, "done", total, total)
            self.db.set_status(self.id, "done", seo_status="done")
        except Cancelled:
            self.db.set_seo(self.id, result)
            self.db.set_status(self.id, "done", seo_status="canceled")
        except Exception as e:  # noqa: BLE001
            self.db.set_seo(self.id, result)
            self.db.set_status(self.id, "done", seo_status="error", error=f"{e.__class__.__name__}: {e}"[:300])
        finally:
            self._unregister()


seocheck_errors = (httpx.HTTPError, OSError, ValueError, UnicodeError, asyncio.TimeoutError)


# ---- indítók ----
def start_passive(db, scan_id: str, domain: str, opts: dict) -> Engine:
    eng = Engine(db, scan_id, domain, opts)
    asyncio.create_task(eng.run_passive())
    return eng


def start_active(db, scan_id: str, opts: dict) -> Engine:
    s = db.get_scan(scan_id)
    merged = {**(s.get("opts") or {}), **opts}
    eng = Engine(db, scan_id, s["domain"], merged)
    asyncio.create_task(eng.run_active())
    return eng


def start_cve(db, scan_id: str) -> Engine:
    s = db.get_scan(scan_id)
    eng = Engine(db, scan_id, s["domain"], s.get("opts") or {})
    asyncio.create_task(eng.run_cve())
    return eng


def start_disco(db, scan_id: str) -> Engine:
    s = db.get_scan(scan_id)
    eng = Engine(db, scan_id, s["domain"], s.get("opts") or {})
    asyncio.create_task(eng.run_disco())
    return eng


def start_svc(db, scan_id: str) -> Engine:
    s = db.get_scan(scan_id)
    eng = Engine(db, scan_id, s["domain"], s.get("opts") or {})
    asyncio.create_task(eng.run_svc())
    return eng


def start_seo(db, scan_id: str, full: list[str], quick: list[str]) -> Engine:
    s = db.get_scan(scan_id)
    eng = Engine(db, scan_id, s["domain"], s.get("opts") or {})
    asyncio.create_task(eng.run_seo(full, quick))
    return eng


def start_subdomains(db, scan_id: str) -> Engine:
    s = db.get_scan(scan_id)
    eng = Engine(db, scan_id, s["domain"], s.get("opts") or {})
    asyncio.create_task(eng.run_subdomains())
    return eng


def start_ext(db, scan_id: str, kind: str, keywords: list[str] | None = None, optin: bool = False) -> Engine:
    s = db.get_scan(scan_id)
    eng = Engine(db, scan_id, s["domain"], {**(s.get("opts") or {}), **({"dns_udp_probes": True} if optin else {})})
    asyncio.create_task(eng.run_ext(kind, keywords))
    return eng


def start_lookalike(db, scan_id: str) -> Engine:
    s = db.get_scan(scan_id)
    eng = Engine(db, scan_id, s["domain"], s.get("opts") or {})
    asyncio.create_task(eng.run_lookalike())
    return eng


def cancel_scan(scan_id: str) -> bool:
    engs = list(_ENGINES.get(scan_id) or ())
    for eng in engs:
        eng.cancel()
    return bool(engs)
