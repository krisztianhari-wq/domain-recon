"""AI Recon webes API (/api/ai/*): futás indítása, listázás, élő eseménynapló, gráf, leállítás.

Ugyanaz a védelem érvényes rá, mint a recon többi végpontjára (a main.py middleware-je: proxy-titok, Host,
törzsméret). Egyszerre legfeljebb `RECON_AI_MAX` futás (alap 1). A kulcs: ANTHROPIC_API_KEY vagy
ANTHROPIC_API_KEY_FILE (Docker secret) – ha nincs, a felület ezt jelzi, indítani nem lehet.
"""
from __future__ import annotations

import asyncio
import json
import os
import re

from fastapi import APIRouter, HTTPException, Request

from app import ipgroup
from app.airecon import coverage as rcov
from app.airecon import graph as rgraph
from app.airecon.agent import ALL_TOOLS, AUTO_MIN
from app.airecon import run as rrun
from app.airecon.scope import normalize_target
from app.airecon.store import Store
from app.airecon import tools as rtools

MAX_RUNS = int(os.getenv("RECON_AI_MAX", "1"))
MAX_SEEDS = 10
LIMITS = {"budget": (0.5, 20.0), "minutes": (5, 240), "max_depth": (1, 4)}
# Választható modellek (az első az alap). A Haiku szándékosan nincs: nincs hozzá szerveroldali refusal-fallback.
MODELS = [{"id": "claude-opus-5-5", "label": "Opus 5.5", "price": 1.0},
          {"id": "claude-sonnet-5-5", "label": "Sonnet 5.5", "price": 0.5}]
_RUN_ID = re.compile(r"^ai-[0-9a-f]{10}$")


def make_router(db) -> APIRouter:
    store = Store(db)
    tasks: dict[str, asyncio.Task] = {}
    agents: dict = {}
    r = APIRouter(prefix="/api/ai")
    # Csak a szerver indulásakor, nem importkor: egy `from app import main` (pl. diagnosztika a futó konténerben)
    # különben a folyamatban lévő futásokat „interrupted” hibával jelölte meg (2026-11-30).
    r.add_event_handler("startup", store.mark_interrupted)

    def _live() -> list[str]:
        for k in [k for k, t in tasks.items() if t.done()]:
            tasks.pop(k, None)
            agents.pop(k, None)
        return list(tasks)

    def _audit(request: Request, action: str, run_id: str, run: dict) -> None:
        """Hozzáférési napló; a cél domainje a futás első seedje."""
        try:
            seeds = run.get("seeds")
            if isinstance(seeds, str):
                seeds = json.loads(seeds)
            db.log_access(getattr(request.state, "started_by", None), action, run_id, ", ".join(seeds or [])[:200])
        except Exception:  # noqa: BLE001
            pass

    def _run_or_404(run_id: str) -> dict:
        run = store.get_run(run_id) if _RUN_ID.match(run_id or "") else None
        if not run:
            raise HTTPException(404, "no such run")
        run.pop("snapshot", None)
        run["live"] = run_id in _live()
        return run

    @r.get("/status")
    async def status():
        return {"available": rrun.key_available(), "running": _live(), "max_runs": MAX_RUNS, "limits": LIMITS,
                "models": MODELS, "tools": len(ALL_TOOLS)}

    @r.post("/run")
    async def start_run(request: Request):
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            raise HTTPException(400, "invalid JSON")
        if body.get("authorized") is not True:
            raise HTTPException(400, "authorization must be confirmed")
        if not rrun.key_available():
            raise HTTPException(503, "no Anthropic API key configured on the server")
        if len(_live()) >= MAX_RUNS:
            raise HTTPException(409, "another AI Recon run is in progress")
        raw = body.get("seeds") or []
        if isinstance(raw, str):
            raw = re.split(r"[\s,;]+", raw)
        seeds = [n[1] for n in (normalize_target(s) for s in raw if s) if n][:MAX_SEEDS]
        if not seeds:
            raise HTTPException(400, "give at least one domain or public IP")
        try:
            budget = min(max(float(body.get("budget", 10)), LIMITS["budget"][0]), LIMITS["budget"][1])
            raw_min = body.get("minutes", "auto")
            auto_time = raw_min in ("auto", 0, "0", None)       # alapból a leltár méretéhez igazodik
            minutes = AUTO_MIN if auto_time else \
                min(max(float(raw_min), LIMITS["minutes"][0]), LIMITS["minutes"][1])
            depth = int(min(max(int(body.get("max_depth", 3)), LIMITS["max_depth"][0]), LIMITS["max_depth"][1]))
        except (TypeError, ValueError):
            raise HTTPException(400, "invalid number")
        model = body.get("model") or MODELS[0]["id"]
        if model not in {m["id"] for m in MODELS}:
            raise HTTPException(400, "unknown model")
        anon = body.get("anon")
        anon = anon if isinstance(anon, bool) else None
        run_id = rrun.new_run_id()
        started_by = getattr(request.state, "started_by", None)

        async def go():
            try:
                await rrun.start(db, seeds, budget_usd=budget, minutes=minutes, max_depth=depth, anon=anon, model=model,
                                 auto_time=auto_time, run_id=run_id, registry=agents, started_by=started_by,
                                 dns_udp=body.get("dns_udp_probes") is True, clean=body.get("clean") is True)
            except asyncio.CancelledError:
                pass                              # a start() „canceled”-re állította
            except Exception:  # noqa: BLE001     – az ügynök a hibát a futás rekordjába írja
                if (store.get_run(run_id) or {}).get("status") == "running":
                    store.update_run(run_id, status="error", error="failed to start")

        tasks[run_id] = asyncio.create_task(go())
        await asyncio.sleep(0)                    # a futás-rekord létrejöjjön, mire a felület lekéri
        return {"id": run_id}

    @r.get("/runs")
    async def runs():
        live = set(_live())

        def counts(run_id):
            hs = db.hosts(run_id)
            return {"hosts": len(hs), "alive": sum(1 for h in hs if h.get("alive")),
                    "scanned": sum(1 for h in hs if h.get("scanned"))}
        return [{k: x.get(k) for k in ("id", "seeds", "status", "model", "budget_usd", "spent_usd", "critical",
                                       "started", "finished", "opts")} | {"live": x["id"] in live, "hidden": bool(x.get("hidden"))}
                | counts(x["id"]) for x in store.recent_runs()]

    @r.get("/run/{run_id}")
    async def run_detail(run_id: str, request: Request):
        run = _run_or_404(run_id)
        if not run["live"]:          # a futó futás pollozása nem „megnyitás”
            _audit(request, "view", run_id, run)
        # a Találatok mérő ugyanazzal az IP-szintű összevonással számol, mint a „N critical” jelvény
        run["sev_counts"] = ipgroup.severity_counts(
            db.hosts(run_id), [e["payload"] for e in store.events(run_id) if e["kind"] == "finding"], rtools._findings)
        run["coverage"] = rcov.for_run(run, db.hosts(run_id))     # host × ellenőrzés mátrix (nem a nyers jelölések)
        return run

    @r.get("/run/{run_id}/events")
    async def run_events(run_id: str, after: int = 0):
        _run_or_404(run_id)
        return store.events(run_id, after=max(0, after))

    @r.get("/run/{run_id}/graph")
    async def run_graph(run_id: str):
        _run_or_404(run_id)
        return rgraph.build(store, run_id)

    @r.post("/run/{run_id}/report")
    async def late_report(run_id: str):
        """Riport utólag egy megszakadt (canceled / error) futáshoz az addig gyűjtött adatokból."""
        run = _run_or_404(run_id)
        if run["live"]:
            raise HTTPException(409, "run is in progress")
        if not rrun.late_report_possible(run):
            raise HTTPException(409, "this run already has a report or was not interrupted")
        if not rrun.key_available():
            raise HTTPException(503, "no Anthropic API key configured on the server")

        async def go():
            try:
                await rrun.late_report(db, run_id)
            except Exception as e:  # noqa: BLE001
                store.event(run_id, "stop", {"by": "error", "reason": f"late report failed: {e.__class__.__name__}"})

        tasks[run_id] = asyncio.create_task(go())
        await asyncio.sleep(0)
        return {"ok": True}

    @r.post("/run/{run_id}/hide")
    async def hide_run(run_id: str, request: Request, hidden: bool = True):
        """Küldetésnapló: csempe elrejtése / visszahozása (szerveroldali jelző, minden eszközön érvényes)."""
        _audit(request, "hide" if hidden else "unhide", run_id, _run_or_404(run_id))
        store.update_run(run_id, hidden=1 if hidden else 0)
        return {"ok": True, "hidden": hidden}

    @r.delete("/run/{run_id}")
    async def delete_run(run_id: str, request: Request):
        """Végleges törlés: futás + napló + a hozzá tartozó leltár. Futó vizsgálat nem törölhető."""
        run = _run_or_404(run_id)
        if run["live"]:
            raise HTTPException(409, "run is in progress")
        _audit(request, "delete", run_id, run)
        store.delete_run(run_id)
        if run.get("scan_id") and db.get_scan(run["scan_id"]):
            db.delete_scan(run["scan_id"])
        return {"deleted": True}

    @r.post("/run/{run_id}/stop")
    async def stop_run(run_id: str, force: bool = False):
        """Első Stop: az ügynök a következő körnél zár és megírja az összefoglalót.
        `force=true`: azonnali megszakítás (összefoglaló nélkül, ha egy eszköz épp sokáig fut)."""
        _run_or_404(run_id)
        t = tasks.get(run_id)
        if not t or t.done():
            raise HTTPException(409, "run is not in progress")
        ag = agents.get(run_id)
        if force or not ag:
            t.cancel()
            return {"ok": True, "mode": "force"}
        ag.stop_requested = True
        return {"ok": True, "mode": "graceful"}

    return r
