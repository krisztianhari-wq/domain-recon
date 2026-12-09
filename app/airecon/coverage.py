"""AI Recon lefedettségi mátrix: host × ellenőrzés állapota (4. fázis, Codex 4/12).

Az állapot kétféleképp jön: (1) a host rekordjából származtatva (`done` = az ellenőrzés mezője megvan, `n_a` = nem
értelmezett, pl. nem élő host), (2) a harness jelöléseiből (`marks`: hiba, szabály miatt kihagyva). A származtatott
`done` mindig előbbre való: egy későbbi sikeres futás felülírja a korábbi hibajelölést.

Állapotok: done | error | skipped_rule | skipped_budget | n_a | pending (még nem futott) | not_run (a futás végén
sem futott, de nem keret miatt: az ügynök nem kérte / leállították).
A tárolás az `ai_runs.coverage` oszlopban (JSON): {marks, domains, matrix}; a `matrix` a futás végén fagy be.
"""
from __future__ import annotations

import ipaddress

from app.airecon.scope import PASSIVE, ip_class
from app.psl import registrable

CHECKS = ["resolve", "portscan", "fingerprint", "cve", "exposed_tools", "content_discovery", "supply_chain", "tls_pq", "posture"]
DONE, ERROR, SKIP_RULE, SKIP_BUDGET, NA, PENDING, NOT_RUN = (
    "done", "error", "skipped_rule", "skipped_budget", "n_a", "pending", "not_run")
STATES = [DONE, ERROR, SKIP_RULE, SKIP_BUDGET, NA, PENDING, NOT_RUN]
BUDGET_REASONS = ("budget limit", "time limit")    # a futás vége (agent `reason`), amikor a függő = keret miatt kimaradt
GAPS = (ERROR, SKIP_RULE, SKIP_BUDGET, PENDING, NOT_RUN)
# Domain-szintű ellenőrzések (seed regisztrált domainenként egyszer, az alapkör futtatja – 2026-12-09, Codex 8. pont:
# ezek korábban csak az ügynök döntésén múltak, és időhiánynál kimaradtak). Állapotuk: domains[d]["checks"][tool].
DOMAIN_CHECKS = ["domain_meta", "related_domains", "code_search", "cloud_buckets", "mobile_app_inventory",
                 "lookalike_domains"]   # „rés”: ami nem kész és nem is értelmetlen
_RESOLVE_OK = ("ok", "cname_only", "nxdomain", "no_address")   # a feloldás megtörtént (az eredmény negatív is lehet)


def _is_ip(name: str) -> bool:
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


def _derive(h: dict, check: str, domains: dict) -> tuple[str, str] | None:
    """Az adatból eldönthető állapot (állapot, ok), vagy None (a jelölés / `pending` dönt)."""
    name = h["host"]
    alive = bool(h.get("alive"))
    passive = h.get("scope") == PASSIVE
    ips = h.get("ips") or []
    cdn = bool(ips) and all(ip_class(ip, h) for ip in ips)
    if check == "resolve":
        r = h.get("resolve")
        if r in _RESOLVE_OK:
            return DONE, "" if r in ("ok", "cname_only") else r
        if r == "error":
            return ERROR, "resolver error (not proof that the name does not exist)"
        return (DONE, "") if ("ips" in h or _is_ip(name)) else None
    if check == "posture":
        n_host = registrable(name) == name and not _is_ip(name)
        if not n_host:
            return NA, "not a registrable domain"
        return (DONE, "") if (name in domains and (domains[name] or {}).get("posture")) or h.get("dns_posture") else None
    if not alive:
        return NA, "not alive"
    if check in ("cve", "exposed_tools", "content_discovery", "supply_chain"):
        key = {"cve": "cve", "exposed_tools": "svc", "content_discovery": "disco", "supply_chain": "supply"}[check]
        if key in h:
            return DONE, ""
        return (SKIP_RULE, "scope: passive_only (lookalike)") if passive else None
    # portscan / fingerprint / tls_pq: ugyanazt a szabályt követik
    if passive:
        return SKIP_RULE, "scope: passive_only (lookalike)"
    if h.get("scanned"):
        ports = h.get("ports") or []
        if check == "portscan":
            return DONE, "" if ports else "no open ports"
        if not ports:
            return NA, "no open ports"
        if check == "fingerprint":
            return DONE, ""
        return (DONE, "") if h.get("pq") else (NA, "no TLS / SSH / STARTTLS service measured")
    if cdn:
        return SKIP_RULE, "CDN / large cloud IP: not scanned yet (only 443/80 by host name)"
    return None


def cell(h: dict, check: str, marks: dict, domains: dict) -> tuple[str, str]:
    d = _derive(h, check, domains)
    if d:
        return d
    m = (marks.get(h["host"]) or {}).get(check)
    if m:
        return m["s"], m.get("why", "")
    return PENDING, ""


def compute(hosts: list[dict], marks: dict | None = None, domains: dict | None = None, seeds: list[str] | None = None,
            final_reason: str | None = None) -> dict:
    """A mátrix. `final_reason` megadva (a futás vége): a függő cellák keret miatt kimaradtnak (budget / time limit) vagy
    nem futottnak számítanak. A nem leltárbeli, nem feloldódó seed-domain külön sorként jön (feloldva: nincs cím)."""
    marks, domains = marks or {}, domains or {}
    have = {h["host"] for h in hosts}
    rows_in = list(hosts) + [{"host": s, "alive": False, "resolve": "nxdomain", "ips": []}
                             for s in (seeds or []) if s not in have and not _is_ip(s)]
    rows, totals = [], {c: {s: 0 for s in STATES} for c in CHECKS}
    for h in rows_in:
        cells, why = {}, {}
        for c in CHECKS:
            s, w = cell(h, c, marks, domains)
            if s == PENDING and final_reason is not None:
                s, w = (SKIP_BUDGET, final_reason) if final_reason in BUDGET_REASONS else (NOT_RUN, final_reason)
            cells[c] = s
            if w:
                why[c] = w
            totals[c][s] += 1
        row = {"host": h["host"], "cells": cells}
        if why:
            row["why"] = why
        if h.get("scope"):
            row["scope"] = h["scope"]
        rows.append(row)
    dchecks = {}
    for d, v in domains.items():
        ch = (v or {}).get("checks")
        if ch:
            dchecks[d] = {c: (ch[c] if c in ch else (PENDING if final_reason is None else
                                                      (SKIP_BUDGET if final_reason in BUDGET_REASONS else NOT_RUN)))
                          for c in DOMAIN_CHECKS}
    return {"checks": CHECKS, "n_hosts": len(rows), "totals": totals, "rows": rows, "final": final_reason is not None,
            **({"domain_checks": dchecks} if dchecks else {})}


def gaps(matrix: dict, limit: int = 80) -> list[dict]:
    """Csak a rések (nem kész és nem értelmetlen cellák) hostonként."""
    out = []
    for r in matrix["rows"]:
        g = {c: {"state": s, **({"why": r["why"][c]} if c in r.get("why", {}) else {})}
             for c, s in r["cells"].items() if s in GAPS}
        if g:
            out.append({"host": r["host"], "gaps": g})
    return out[:limit]


TABLE_HEAD = ["check", "done", "error", "skipped (rule)", "skipped (budget)", "n/a", "not run / pending"]


def table_rows(matrix: dict) -> list[list]:
    """Összesítő tábla: ellenőrzésenként a cellák száma állapot szerint (a riport mindhárom formátumának közös adata)."""
    out = []
    for c in matrix["checks"]:
        t = matrix["totals"][c]
        out.append([c, t[DONE], t[ERROR], t[SKIP_RULE], t[SKIP_BUDGET], t[NA], t[PENDING] + t[NOT_RUN]])
    dc = matrix.get("domain_checks") or {}
    for c in DOMAIN_CHECKS if dc else []:          # domainenként egy cella: „domain: <eszköz>” sor
        st = [v.get(c, PENDING) for v in dc.values()]
        out.append([f"domain: {c}", st.count(DONE), st.count(ERROR), st.count(SKIP_RULE), st.count(SKIP_BUDGET),
                    st.count(NA), st.count(PENDING) + st.count(NOT_RUN)])
    return out


def gap_rows(matrix: dict, limit: int = 60) -> list[tuple[str, str]]:
    """(host, rések szövege) – csak a nem kész és nem értelmetlen cellák; az ok zárójelben."""
    out = []
    for g in gaps(matrix, 10_000):
        out.append((g["host"], "; ".join(f"{c}: {v['state']}" + (f" ({v['why']})" if v.get("why") else "")
                                         for c, v in g["gaps"].items())))
    return out[:limit]


def summary_lines(matrix: dict) -> list[str]:
    """Rövid, ember által olvasható összegzés ellenőrzésenként (kickoffhoz, naplóhoz)."""
    out = []
    for c in matrix["checks"]:
        t = matrix["totals"][c]
        bits = [f"{t[s]} {s}" for s in STATES if t[s]]
        out.append(f"{c}: " + ", ".join(bits))
    return out


class Coverage:
    """Egy futás jelölései (harness írja). A mentés az `ai_runs.coverage` oszlopba megy, ha van futás-rekord."""

    def __init__(self, db, run_id: str, seeds: list[str] | None = None):
        self.db, self.run_id, self.seeds = db, run_id, list(seeds or [])
        self.marks: dict[str, dict[str, dict]] = {}
        self.domains: dict[str, dict] = {}
        self.matrix: dict | None = None      # a futás végén befagyasztott mátrix

    def mark(self, host: str, check: str | list[str], state: str, why: str = "") -> None:
        """Jelölés egy vagy több ellenőrzésre (csak hibát / kihagyást jelölünk; a `done` az adatból származik)."""
        for c in [check] if isinstance(check, str) else check:
            if c in CHECKS and state in (ERROR, SKIP_RULE, SKIP_BUDGET):
                self.marks.setdefault(host, {})[c] = {"s": state, "why": why[:200]}

    def mark_many(self, hosts, check: str | list[str], state: str, why: str = "") -> None:
        for h in hosts:
            self.mark(h, check, state, why)

    def set_domain(self, domain: str, **data) -> None:
        self.domains.setdefault(domain, {}).update(data)

    def live(self, hosts: list[dict] | None = None) -> dict:
        hosts = hosts if hosts is not None else self.db.hosts(self.run_id)
        return compute(hosts, self.marks, self.domains, self.seeds)

    def load(self, blob: dict | None) -> None:
        """A korábban mentett jelölések visszatöltése (utólagos riportnál)."""
        blob = blob or {}
        self.marks.update(blob.get("marks") or {})
        self.domains.update(blob.get("domains") or {})

    def freeze(self, reason: str) -> dict:
        self.matrix = compute(self.db.hosts(self.run_id), self.marks, self.domains, self.seeds, final_reason=reason)
        self.save()
        return self.matrix

    def blob(self) -> dict:
        return {"marks": self.marks, "domains": self.domains, "matrix": self.matrix}

    def save(self) -> None:
        from app.airecon.store import Store
        try:
            Store(self.db).update_run(self.run_id, coverage=self.blob())
        except Exception:  # noqa: BLE001 – a mentés hibája nem állíthatja le a futást
            pass


def for_run(run: dict | None, hosts: list[dict]) -> dict | None:
    """A felületnek / riportnak: a befagyasztott mátrix, különben élőben számolt a mentett jelölésekből."""
    if not run:
        return None
    blob = run.get("coverage") or {}
    if blob.get("matrix"):
        return blob["matrix"]
    if not hosts and not blob:
        return None
    return compute(hosts, blob.get("marks"), blob.get("domains"), run.get("seeds"))
