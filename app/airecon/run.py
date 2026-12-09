"""AI Recon futás indítása: scan-rekord + seedek a leltárba + az ügynök elindítása.
A CLI (`python -m app.cli airecon …`) és később a webes felület is ezt hívja."""
from __future__ import annotations

import asyncio
import json
import os
import secrets
import time

from app import brandefense
from app.airecon import diff as rdiff
from app.airecon import tools as rtools
from app.airecon import agent as _agent
from app.airecon.agent import (DEFAULT_MODEL, SUMMARY_PROMPT, Agent, coverage_note, run_critical, scanner_highlights,
                               scanner_note)
from app.engine import scannable
from app.psl import registrable
from app.airecon.anon import Anonymizer
from app.airecon.scope import DEFAULT_MAX_DEPTH, Scope, normalize_target
from app.airecon.store import Store
from app.airecon.tools import ToolContext

AUTH_TEXT = ("I confirm that I have written authorization to assess these targets and the infrastructure "
             "related to them.")


def _load_key_file() -> None:
    """ANTHROPIC_API_KEY_FILE (pl. Docker secret /run/secrets/anthropic_api_key) → ANTHROPIC_API_KEY,
    ha az env-ben nincs kulcs. A kulcs értéke sehol nem kerül naplóba (az osint-dd mintája)."""
    if os.environ.get("ANTHROPIC_API_KEY"):
        return
    f = os.environ.get("ANTHROPIC_API_KEY_FILE")
    if f:
        try:
            v = open(f, encoding="utf-8").read().strip()
            if v:
                os.environ["ANTHROPIC_API_KEY"] = v
        except OSError:
            pass


def new_run_id() -> str:
    return "ai-" + secrets.token_hex(5)


def key_available() -> bool:
    _load_key_file()
    return bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))


def default_anon(domains: list[str]) -> bool:
    """Alapból anonimizál, kivéve ha minden seed a saját domainek közt van (RECON_OWN_DOMAINS, vesszővel)."""
    own = {d.strip().lower() for d in os.environ.get("RECON_OWN_DOMAINS", "").split(",") if d.strip()}
    return not (domains and all(any(d == o or d.endswith("." + o) for o in own) for d in domains))


PREV_MAX_HOSTS = 400        # az előző futásból legfeljebb ennyi host kerül vissza a leltárba
PREV_MAX_LEADS = 40
BD_MAX_LIST = 60           # a kickoffban legfeljebb ennyi Brandefense-host neve
PREV_RUNS = 3              # ennyi előző futás hostjainak uniója (egy hiányos futás hiánya így nem öröklődik)
CLASSIC_MAX_AGE_DAYS = 60  # ennél nem régebbi klasszikus vizsgálat élő hostjai is visszakerülnek


# Átvételhez elég erős tulajdon-bizonyíték. Az org_prefix NEM: az az adott futás org_ip_lookupjából jön, és a
# csoport-szintű „CETIN” tartomány a testvércégek hostjait is lefedi (2026-12-09: ns2/smtp.cetin.rs a cetin.hu-ban).
# Ha a host tényleg a cégé, a mostani futás org_ip_lookupja újra megjelöli.
STRONG_PROV = {"ct_san", "classic_scan"}


def _in_scope_carry(h: dict, roots: set[str]) -> bool:
    """Átvehető-e egy korábbi futás hostja: a seed regisztrált domainje alatt van, vagy erős bizonyítéka van
    (a puszta shared_ns / import / previous_run nem az – a szennyeződés így nem öröklődik tovább). A lookalike
    jelölés passzív marad, azt megtartjuk."""
    if h.get("scope") == "passive_only":
        return True
    name = h["host"]
    n = normalize_target(name)
    if n and n[0] == "host" and registrable(name) in roots:
        return True
    return bool(STRONG_PROV & set(h.get("provenance") or []))


async def _carry_over(db, store: Store, run_id: str, engine) -> str:
    """Az előző (lezárt, pillanatképes) futás ugyanezekre a seedekre: az élő hostjai visszakerülnek a leltárba
    (a passzív források futásonként mást adnak, így nem esnek ki), és a kickoff megkapja a korábbi leleteket és a
    nem-webes portú hostokat újraellenőrzésre (2026-11-30, Krisz: a Sonnet ne kezdjen nulláról). -> kickoff-kiegészítés."""
    prevs = store.previous_runs(run_id, PREV_RUNS)
    # A klasszikus (nem AI) vizsgálatok hostjai is: a passzív források napról napra mást adnak, és egy 2026-11-30-i
    # csoportkörben két kritikus host azért maradt ki, mert csak a két nappal korábbi klasszikus vizsgálatban szerepelt.
    run = store.get_run(run_id) or {}
    classic = [c for c in (db.latest_classic_scan(seed, CLASSIC_MAX_AGE_DAYS * 86400)
                           for seed in run.get("seeds") or []) if c]
    if not prevs and not classic:
        return ""
    roots = {registrable(s) for s in run.get("seeds") or [] if (normalize_target(s) or ("",))[0] == "host"}
    skipped = 0
    seen: dict[str, tuple[dict, str]] = {}
    for p in prevs:                                  # az újabb futás rekordja nyer
        for h in db.hosts(p["id"]):
            if h.get("alive") and not _in_scope_carry(h, roots):
                skipped += 1
                continue
            if h.get("alive") and h["host"] not in seen:   # a lookalike jelölés is visszatér (passzív marad)
                seen[h["host"]] = (h, "lookalike" if h.get("scope") == "passive_only" else "previous_run")
    classic_hosts = []
    for c in classic:
        for h in db.hosts(c["id"]):
            if h.get("alive") and not _in_scope_carry(h, roots):
                skipped += 1
                continue
            if h.get("alive"):
                classic_hosts.append(h)
                seen.setdefault(h["host"], (h, "classic_scan"))
    old = list(seen.values())[:PREV_MAX_HOSTS]
    groups: dict[tuple[int, str], list[str]] = {}
    for h, src in old:
        groups.setdefault((max(1, Scope.depth(h)), src), []).append(h["host"])
    added = 0
    for (depth, src), names in sorted(groups.items()):
        ips = [n for n in names if normalize_target(n) and normalize_target(n)[0] == "ip"]
        hosts = [n for n in names if n not in ips]
        res = await engine.add_hosts(hosts, ips, extra={"ai_depth": depth, "found_by": src})
        added += len(res.get("added") or [])
    snap: dict = {}
    for p in reversed(prevs):                        # a legújabb pillanatkép írja felül a régebbit
        snap.update(p.get("snapshot") or {})
    leads = {h for h, v in snap.items() if v.get("findings") or any(p not in (80, 443) for p in v.get("ports") or [])}
    for h in classic_hosts:                          # a klasszikus vizsgálat magas/kritikus leletes hostjai
        if any(f.get("severity") in ("critical", "high") for f in rtools._findings(h)):
            leads.add(h["host"])
    leads = sorted(leads)
    concl, keys = [], set()
    for p in prevs:
        for e in store.events(p["id"]):
            k = (e["payload"].get("host"), e["payload"].get("title"))
            if e["kind"] == "finding" and k not in keys:
                keys.add(k)
                concl.append(f"[{e['payload'].get('severity')}] {k[0]}: {k[1]}")
    day = lambda t: time.strftime("%Y-%m-%d", time.gmtime(t))  # noqa: E731
    src = []
    if prevs:
        src.append(f"{len(prevs)} previous AI run(s) (latest {day(prevs[0]['started'])}, {prevs[0].get('model')})")
    if classic:
        src.append(f"{len(classic)} classic scan(s) ({', '.join(day(c['created']) for c in classic)})")
    ids = ", ".join([p["id"] for p in prevs] + [c["id"] for c in classic])
    store.event(run_id, "note", {"text": f"Earlier scans {ids}: {added} of their {len(old)} alive hosts re-added to "
                                         f"the inventory; {len(leads)} hosts to re-check."
                                         + (f" {skipped} out-of-scope hosts were not carried over." if skipped else "")})
    return (f"\nEarlier scans of these seeds exist: {' and '.join(src)}. {added} alive hosts from them were re-added "
            f"to the inventory now (found_by=previous_run / classic_scan), so they are not missed if "
            f"today's passive sources return fewer names. They are an ADDITION, not a replacement: still run "
            f"discover_subdomains (and dns_probe if it finds little) on the seeds first, to find new hosts. "
            f"Re-check these hosts first, they had findings or non-web ports last time: "
            f"{', '.join(leads[:PREV_MAX_LEADS]) or 'none'}"
            + (f" (+{len(leads) - PREV_MAX_LEADS} more)" if len(leads) > PREV_MAX_LEADS else "") + "."
            + (f" Earlier conclusions: {'; '.join(concl[:20])}. Confirm or revise them." if concl else ""))


async def _brandefense(store: Store, run_id: str, engine, domains: list[str]) -> str:
    """Ha be van állítva a Brandefense-csatoló: az eszközlistájából a seedek alatti / saját névszerveres hostnevek
    a leltárba (found_by=brandefense). Csak hostnév megy tovább; az incidenseket itt le sem kérjük (személyes adat).
    -> kickoff-kiegészítés."""
    if not domains or not brandefense.enabled():
        return ""
    res = await brandefense.asset_hosts(domains)
    if "error" in res:
        store.event(run_id, "note", {"text": f"Brandefense asset list unavailable: {res['error']}"})
        return ""
    # Csak a seed(ek) regisztrált domainje alatti név kerül hostként a leltárba: a Brandefense-fiók a teljes
    # csoportot figyeli (2026-12-09: egy cetinbg.bg-futásba így került cetin.hu / cetin.rs), a többi csak jegyzet.
    roots = {registrable(d) for d in domains}
    all_names = [h["host"] for h in res["hosts"]]
    names = [n for n in all_names if registrable(n) in roots]
    other = len(all_names) - len(names)
    add = await engine.add_hosts(names, [], extra={"ai_depth": 1, "found_by": "brandefense"}) if names else {"added": []}
    added = add.get("added") or []
    store.event(run_id, "note", {"text": f"Brandefense asset list: {len(names)} in-scope names, {len(added)} added "
                                         f"to the inventory ({res['foreign_domains'] + other} out-of-scope names/domains "
                                         f"not added)."})
    if not names:
        return ""
    return (f"\nThe organisation's external monitoring service (Brandefense) lists {len(names)} in-scope host "
            f"names; {len(added)} new ones were added to the inventory now (found_by=brandefense): "
            f"{', '.join(added[:BD_MAX_LIST]) or 'none new'}"
            + (f" (+{len(added) - BD_MAX_LIST} more)" if len(added) > BD_MAX_LIST else "")
            + ". Include them in scanning; names that did not resolve were not added.")


def _kickoff(seeds: list[str], added: list[str], max_depth: int) -> str:
    missing = [s for s in seeds if s not in added]
    note = (f" Not resolvable (no A/AAAA record), so not in the inventory: {', '.join(missing)} – their subdomains "
            f"may still exist." if missing else "")
    return (f"Seeds: {', '.join(seeds)}. Resolvable seeds are in the inventory at depth 0 ({len(added)} added).{note}\n"
            f"Expansion depth limit: {max_depth}. Map the external attack surface: discover related hosts, "
            f"scan and check them, follow the leads, and record conclusions. Start now.")


async def start(db, seeds: list[str], *, budget_usd: float = 10.0, minutes: float = 120,
                model: str = DEFAULT_MODEL, effort: str = "medium", max_depth: int = DEFAULT_MAX_DEPTH,
                allow_full: bool = False, anon: bool | None = None, client=None, log=None,
                run_id: str | None = None, registry: dict | None = None,
                started_by: str | None = None, baseline: bool | None = None,
                auto_time: bool = False, dns_udp: bool = False, clean: bool = False) -> tuple[str, dict]:
    norm = [n for n in (normalize_target(s) for s in seeds) if n]
    if not norm:
        raise ValueError("no valid seed (domain or IP)")
    domains = [v for k, v in norm if k == "host"]
    ips = [v for k, v in norm if k == "ip" and scannable(v, False)]   # privát / foglalt cím nem lehet seed
    norm = [(k, v) for k, v in norm if k == "host" or v in ips]
    if not norm:
        raise ValueError("no valid public seed (domain or IP)")
    run_id = run_id or new_run_id()
    use_anon = default_anon(domains) if anon is None else anon
    opts = {"target_kind": "hostlist", "target_hosts": domains, "target_ips": ips, "ai": True}
    db.create_scan(run_id, (domains or ips)[0], opts, started_by=started_by)
    store = Store(db)
    store.create_run(run_id, run_id, [v for _, v in norm], model, budget_usd,
                     {"minutes": minutes, "auto_minutes": auto_time, "effort": effort, "max_depth": max_depth, "allow_full": allow_full, "dns_udp_probes": dns_udp,
                      "anon": use_anon, "clean": clean}, AUTH_TEXT, started_by=started_by)
    ctx = ToolContext(db, run_id, Scope([v for _, v in norm], max_depth),
                      {"allow_full": allow_full, "dns_udp_probes": dns_udp, "clean": clean})
    if client is None:
        import anthropic                       # a klasszikus recon nem igényli az SDK-t
        _load_key_file()
        client = anthropic.AsyncAnthropic()
    agent = Agent(ctx, store, run_id, client, model=model, budget_usd=budget_usd, minutes=minutes,
                  effort=effort, log=log, auto_time=auto_time, anon=Anonymizer([v for _, v in norm], enabled=use_anon))
    if registry is not None:
        registry[run_id] = agent               # a webes Stop ezen át kér leállást
    try:
        seeded = await ctx.engine().add_hosts(domains, ips, extra={"ai_depth": 0, "found_by": "seed"})
        # „tiszta futás”: nincs átvétel az előzményekből (a friss felderítés és a Brandefense eszközlista ettől még fut)
        carry = "" if clean else await _carry_over(db, store, run_id, ctx.engine())
        if clean:
            store.event(run_id, "note", {"text": "Clean run: no hosts, conclusions or diff baseline from earlier runs."})
        carry += await _brandefense(store, run_id, ctx.engine(), domains)
        db.set_status(run_id, "done")
        result = await agent.run(_kickoff([v for _, v in norm], seeded["added"], max_depth) + carry,
                                 baseline=_agent.BASELINE if baseline is None else baseline)
    except (asyncio.CancelledError, KeyboardInterrupt):
        store.update_run(run_id, status="canceled", finished=int(time.time()))
        raise
    return run_id, result


LATE_STATUSES = ("canceled", "error")
LATE_EVENTS = ("goal", "goal_closed", "finding", "note", "decision", "stop", "refusal")


def late_report_possible(run: dict | None) -> bool:
    return bool(run) and run["status"] in LATE_STATUSES and not run.get("summary")


async def late_report(db, run_id: str, client=None, log=None) -> str:
    """Riport egy megszakadt futáshoz (pl. szerver-újraindítás) a már összegyűjtött adatokból: a leltár, a
    leletek és az ügynök jegyzetei egyetlen API-hívásban. Pillanatképet és diffet is ment. Az állapot marad."""
    store = Store(db)
    run = store.get_run(run_id)
    if not late_report_possible(run):
        raise ValueError("this run already has a report or is not interrupted")
    opts = run.get("opts") or {}
    seeds = run["seeds"]
    ctx = ToolContext(db, run_id, Scope(seeds, opts.get("max_depth", DEFAULT_MAX_DEPTH)), {})
    if client is None:
        import anthropic
        _load_key_file()
        client = anthropic.AsyncAnthropic()
    agent = Agent(ctx, store, run_id, client, model=run["model"] or DEFAULT_MODEL, budget_usd=5, minutes=15,
                  effort=opts.get("effort", "medium"), log=log, anon=Anonymizer(seeds, enabled=bool(opts.get("anon"))))
    agent.budget.spent = float(run.get("spent_usd") or 0)           # a futás eddigi költése folytatódik
    agent.budget.tokens.update(run.get("tokens") or {})
    snap = rdiff.snapshot(db, run_id)
    prev = store.previous_run(run_id)
    changes = rdiff.diff(prev["snapshot"], snap) if prev else None
    store.update_run(run_id, snapshot=snap, diff=changes, prev_run=prev["id"] if prev else None)
    ctx.cov.load(run.get("coverage"))
    ctx.cov.freeze("interrupted")              # ami nem futott le, `not_run` (megszakadt futás)
    rows = [rtools._row(h) for h in db.hosts(run_id)]
    found = [{**rtools._row(h), "details": rtools._findings(h)[:12]} for h in db.hosts(run_id) if rtools._findings(h)]
    log_lines = [{"kind": e["kind"], **{k: v for k, v in e["payload"].items() if k in ("text", "title", "host", "severity",
                                                                                       "evidence", "reason", "by")}}
                 for e in store.events(run_id) if e["kind"] in LATE_EVENTS]
    data = {"interrupted": run.get("error") or "the run was canceled before it could write its report",
            "inventory": rows, "hosts_with_findings": found, "agent_log": log_lines[-300:]}
    extra = ("This run was INTERRUPTED (" + data["interrupted"] + ") before the agent finished, so the conversation is "
             "not available; write the report from the data below. Say clearly in Coverage that the run was "
             "interrupted and what was probably not covered (e.g. hosts with scanned=false).")
    if changes is not None:
        extra += (" Add a section 'Changes since the previous run' (" + time.strftime("%Y-%m-%d", time.gmtime(prev["started"]))
                  + "): " + json.dumps(changes, ensure_ascii=False) + " Hosts in not_rescanned were not port-scanned "
                  "in this run: list them as not re-checked, not as changes.")
    extra += scanner_note(scanner_highlights(db, run_id)) + coverage_note(ctx.cov.matrix)
    body = json.dumps(data, ensure_ascii=False, default=str)[:350000]
    text = await agent._summary([], content=SUMMARY_PROMPT + "\n\n" + agent.anon.out(extra + "\n\nDATA:\n" + body))
    crit = run_critical(db.hosts(run_id), store.events(run_id))
    store.update_run(run_id, summary=text, critical=crit)
    return text
