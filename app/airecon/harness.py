"""AI Recon harness-szabályok (7. fázis): pontozás, eszkalációs létra, közös feladatnapló.

Mindhárom determinisztikus, a kód tartja be – nem a prompt. Az LLM rangsorol és elemez; az, hogy mi futhat, mi
számít duplikációnak és mi a fontos, itt dől el.

1. Pontozás: kitettség × hatás × bizonyosság × tulajdon-bizonyosság × frissesség, KEV/EPSS módosítóval.
   Ez adja az ügynöknek a „következő lépés” javaslatot és a riport sorrendjét.
2. Eszkalációs létra: passzív bizonyíték (0) → tulajdon megerősítése (1) → csak olvasó HTTP/TLS (2) →
   szolgáltatás-szkennelés (3) → csak jóváhagyott mély ellenőrzés (4). A host tulajdon-bizonyossága szabja meg a
   legmagasabb szintet; harmadik fél együttes előfordulása (csak közös IP) passzív marad.
3. Feladatnapló (TaskBoard): ki mit vett fel és mi kész; ugyanazt a (host, ellenőrzés) párt két ügynök nem futtatja.
"""
from __future__ import annotations

import time

from app.airecon.scope import ACTIVE, APPROVAL, PASSIVE

# ------------------------------- pontozás -------------------------------
IMPACT = {"critical": 10.0, "high": 7.0, "medium": 4.0, "low": 2.0, "info": 0.5}
# bizonyosság: mennyire megfigyelt tény (nem verzió-találgatás)
CERTAINTY = {"observed": 1.0, "fingerprint": 0.85, "version": 0.7, "banner": 0.6, "version-distro": 0.4}
OWN = {"strong": 1.0, "shared_ip": 0.6, APPROVAL: 0.5, PASSIVE: 0.1}
WEB_PORTS = {80, 443, 8080, 8443}
UNOWNED_IDS = {"supply-unregistered-domain", "supply-expiring-domain", "supply-dangling-claimable"}
UNOWNED_BOOST = 1.5
SHARED_ONLY = {"shared_ip"}      # csak közös IP = harmadik fél együttes előfordulása, nem tulajdon-bizonyíték


def ownership_class(scope: str | None, prov: list | None) -> str:
    """strong | shared_ip | manual_approval_required | passive_only. Hiányzó döntés: strong (a régi, kapu előtti adat)."""
    prov = list(prov or [])
    if scope == PASSIVE:
        return PASSIVE
    if scope == APPROVAL:
        return APPROVAL
    if prov and set(prov) <= SHARED_ONLY:
        return "shared_ip"
    return "strong"


def exposure(h: dict) -> float:
    if not h.get("alive"):
        return 0.1
    ports = {p.get("port") for p in h.get("ports") or [] if not p.get("silent")}
    x = 1.0 + (0.6 if ports - WEB_PORTS else 0.0) + (0.2 if ports & WEB_PORTS else 0.0)
    ips = h.get("ips") or []
    from app.airecon.scope import ip_class
    if ips and all(ip_class(i, h) for i in ips):       # CDN / nagy felhő: megosztott peremréteg, kevésbé a célé
        x *= 0.7
    return x


def certainty(f: dict) -> float:
    if f.get("kind") in ("vuln", "svc", "disco", "supply"):
        return CERTAINTY["observed"]
    return CERTAINTY.get(f.get("method") or "version", 0.7)


def freshness(h: dict) -> float:
    return 0.8 if (h.get("found_by") in ("previous_run", "classic_scan")) else 1.0


def finding_score(f: dict, h: dict | None = None) -> float:
    """Egy lelet pontszáma a host adataival (h nélkül semleges: kitettség 1, tulajdon strong, frissesség 1)."""
    h = h or {}
    own = OWN.get(ownership_class(h.get("scope"), h.get("provenance")), 1.0)
    mod = 1.0 + (0.5 if f.get("kev") else 0.0) + min(1.0, max(0.0, float(f.get("epss") or 0)))
    if str(f.get("id") or "") in UNOWNED_IDS:        # gazdátlan script-/iframe-domain: aki megszerzi, kódot futtat a célon
        mod *= UNOWNED_BOOST
    expo = exposure(h) if h else 1.0
    return round(IMPACT.get(f.get("severity"), 0.5) * expo * certainty(f) * own * freshness(h) * mod, 3)


def host_score(h: dict, findings: list[dict], gaps: int = 0) -> tuple[float, list[str]]:
    """Host pontja: a legjobb lelet teljes, a többi negyed súllyal; lelet nélkül a nyom (lead) értéke:
    kitettség × tulajdon-bizonyosság (+ nyitott rések). Az okok rövid listája a javaslathoz."""
    own = OWN.get(ownership_class(h.get("scope"), h.get("provenance")), 1.0)
    fs = sorted((finding_score(f, h) for f in findings), reverse=True)
    why = []
    if fs:
        s = fs[0] + 0.25 * sum(fs[1:6])
        top = max(findings, key=lambda f: finding_score(f, h))
        why.append(f"{top.get('severity')}: {str(top.get('title') or top.get('id') or '')[:60]}")
        if any(f.get("kev") for f in findings):
            why.append("KEV")
    else:
        s = exposure(h) * own * 0.5
    if gaps:
        s += 0.4 * gaps * own
        why.append(f"{gaps} open check(s)")
    ports = [p.get("port") for p in h.get("ports") or [] if not p.get("silent")]
    if set(ports) - WEB_PORTS:
        why.append("non-web ports")
    if ownership_class(h.get("scope"), h.get("provenance")) != "strong":
        why.append("ownership unconfirmed")
    return round(s, 3), why


def rank_hosts(hosts: list[dict], findings_of, gaps: dict[str, int] | None = None, limit: int = 5) -> list[dict]:
    """A legnagyobb pontú hostok (javaslat a következő mélyítéshez): [{host, score, why}]."""
    out = []
    for h in hosts:
        if not h.get("alive") or h.get("scope") == PASSIVE:
            continue
        s, why = host_score(h, findings_of(h), (gaps or {}).get(h["host"], 0))
        out.append({"host": h["host"], "score": s, "why": why})
    out.sort(key=lambda r: (-r["score"], r["host"]))
    return out[:limit]


# ------------------------------- eszkalációs létra -------------------------------
L_PASSIVE, L_OWNER, L_READ, L_SERVICE, L_DEEP = 0, 1, 2, 3, 4
LEVEL_NAMES = ["passive evidence", "ownership confirmation", "read-only HTTP/TLS", "service scan", "approved deep check"]
_TOOL_LEVEL = {"cve_check": L_READ, "exposed_tools": L_READ, "content_discovery": L_READ, "supply_chain_map": L_READ,
               "port_scan": L_SERVICE}


def tool_level(tool: str, args: dict | None = None) -> int | None:
    """A szükséges szint; None = a létra nem érinti (passzív / belső eszköz)."""
    if tool == "port_scan" and (args or {}).get("profile") == "full":
        return L_DEEP
    return _TOOL_LEVEL.get(tool)


def max_level(scope: str | None, prov: list | None, opts: dict | None = None) -> int:
    """A host tulajdon-bizonyosságából a legmagasabb engedett szint. A bizonyíték nélküli (manual_approval_required) host
    a szolgáltatás-szkennelésig mehet (Krisz döntése, jelölve marad); a „mély” csak bizonyított tulajdonon és
    kifejezett jóváhagyással (`allow_full`); a csak közös IP-n alapuló együttes előfordulás passzív."""
    cls = ownership_class(scope, prov)
    if cls in (PASSIVE, "shared_ip"):
        return L_PASSIVE
    if cls == APPROVAL:
        return L_SERVICE
    return L_DEEP if (opts or {}).get("allow_full") else L_SERVICE


def ladder_reason(tool: str, args: dict, scope: str | None, prov: list | None, opts: dict | None = None) -> str:
    """Üres = engedett; különben az elutasítás oka (a „scope” előtag miatt a lefedettségi mátrixba skipped_rule kerül)."""
    need = tool_level(tool, args)
    if need is None:
        return ""
    have = max_level(scope, prov, opts)
    if need <= have:
        return ""
    cls = ownership_class(scope, prov)
    if cls == "shared_ip":
        why = "only co-hosted on a shared IP (third-party co-occurrence), ownership not confirmed"
    elif cls == PASSIVE:
        why = "lookalike domain, not owned by the seeds' organisation"
    else:
        why = "the deep level needs confirmed ownership and explicit approval"
    return (f"scope: escalation ladder – {tool} needs level {need} ({LEVEL_NAMES[need]}), this host may only reach "
            f"level {have} ({LEVEL_NAMES[have]}): {why}. Confirm ownership (scope_decision, ownership evidence) first.")


# ------------------------------- közös feladatnapló -------------------------------
PROFILE_RANK = {"service": 1, "common": 2, "full": 3}
BOARD_TOOLS = ("port_scan", "cve_check", "exposed_tools", "content_discovery", "supply_chain_map")


def _norm(h) -> str:
    return str(h or "").strip().lower().rstrip(".")


class TaskBoard:
    """(host, ellenőrzés) → {owner, state: claimed|done|skipped|failed, ts}. Egy futás összes ügynöke ezt használja.
    Az ellenőrzés kulcsa: `portscan:<profil>` (a mélyebb profil fedi a laposabbat; a port_scan a CVE-t is lefuttatja),
    `cve`, `exposed_tools`, `content_discovery`. `failed` újrapróbálható; a `claimed|done|skipped` ismétlése duplikáció."""

    def __init__(self):
        self.tasks: dict[tuple[str, str], dict] = {}

    @staticmethod
    def keys(tool: str, args: dict | None = None) -> list[str]:
        if tool == "port_scan":
            return [f"portscan:{(args or {}).get('profile') or 'service'}", "cve"]
        return [tool.replace("cve_check", "cve")] if tool in BOARD_TOOLS else []

    def _covered(self, host: str, key: str) -> dict | None:
        if key.startswith("portscan:"):
            rank = PROFILE_RANK.get(key.split(":", 1)[1], 1)
            for p, r in PROFILE_RANK.items():
                if r >= rank and (t := self.tasks.get((host, f"portscan:{p}"))) and t["state"] != "failed":
                    return t
            return None
        t = self.tasks.get((host, key))
        return t if t and t["state"] != "failed" else None

    def claim(self, owner: str, tool: str, args: dict, hosts: list[str]) -> tuple[list[str], list[dict]]:
        """-> (futtatandó hostok, duplikáltak [{host, by, state}]). A futtatandókat az owner felveszi."""
        keys = self.keys(tool, args)
        if not keys:
            return list(hosts), []
        main = keys[0]
        todo, dup = [], []
        for h in dict.fromkeys(_norm(x) for x in hosts):
            t = self._covered(h, main)
            if t:
                dup.append({"host": h, "by": t["owner"], "state": t["state"]})
                continue
            todo.append(h)
            for k in keys:
                if not self._covered(h, k):          # a mellék-kulcs (cve) csak akkor vétetik fel, ha nincs már
                    self.tasks[(h, k)] = {"owner": owner, "state": "claimed", "ts": time.time()}
        return todo, dup

    def finish(self, owner: str, tool: str, args: dict, hosts: list[str], ok: bool, skipped: set[str] | None = None) -> None:
        keys = self.keys(tool, args)
        for h in (_norm(x) for x in hosts):
            for k in keys:
                t = self.tasks.get((h, k))
                if t and t["owner"] == owner and t["state"] == "claimed":
                    t["state"] = ("skipped" if h in (skipped or set()) else "done") if ok else "failed"

    def summary(self) -> dict:
        out: dict[str, dict[str, int]] = {}
        for (_, k), t in self.tasks.items():
            out.setdefault(k, {}).setdefault(t["state"], 0)
            out[k][t["state"]] += 1
        return out
