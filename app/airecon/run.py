"""AI Recon futás indítása: scan-rekord + seedek a leltárba + az ügynök elindítása.
A CLI (`python -m app.cli airecon …`) és később a webes felület is ezt hívja."""
from __future__ import annotations

import asyncio
import os
import secrets
import time

from app.airecon.agent import DEFAULT_MODEL, Agent
from app.engine import scannable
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
                run_id: str | None = None, registry: dict | None = None) -> tuple[str, dict]:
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
    db.create_scan(run_id, (domains or ips)[0], opts)
    store = Store(db)
    store.create_run(run_id, run_id, [v for _, v in norm], model, budget_usd,
                     {"minutes": minutes, "effort": effort, "max_depth": max_depth, "allow_full": allow_full,
                      "anon": use_anon}, AUTH_TEXT)
    ctx = ToolContext(db, run_id, Scope([v for _, v in norm], max_depth), {"allow_full": allow_full})
    if client is None:
        import anthropic                       # a klasszikus recon nem igényli az SDK-t
        _load_key_file()
        client = anthropic.AsyncAnthropic()
    agent = Agent(ctx, store, run_id, client, model=model, budget_usd=budget_usd, minutes=minutes,
                  effort=effort, log=log, anon=Anonymizer([v for _, v in norm], enabled=use_anon))
    if registry is not None:
        registry[run_id] = agent               # a webes Stop ezen át kér leállást
    try:
        seeded = await ctx.engine().add_hosts(domains, ips, extra={"ai_depth": 0, "found_by": "seed"})
        db.set_status(run_id, "done")
        result = await agent.run(_kickoff([v for _, v in norm], seeded["added"], max_depth))
    except (asyncio.CancelledError, KeyboardInterrupt):
        store.update_run(run_id, status="canceled", finished=int(time.time()))
        raise
    return run_id, result
