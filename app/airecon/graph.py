"""AI Recon felderítési gráf: cél → eszközhívás (szándék) → találat, az ai_events naplóból.
Alagenseknél: cél → delegálás (alagens) → az alagens céljai → hívások/találatok; a cél-azonosító ügynökönként él.

Kimenet: {"nodes": [{id, kind, label, detail, status?, severity?}], "edges": [{"from", "to"}], "agents": [...]} – a felület (M4)
és az export ezt rajzolja ki. A gráf csak a naplóból épül, nem tárol külön állapotot.
"""
from __future__ import annotations

from app.airecon.store import Store


def _short(s, n=90) -> str:
    s = " ".join(str(s or "").split())
    return s if len(s) <= n else s[:n - 1] + "…"


def build(store: Store, run_id: str) -> dict:
    nodes: dict[int, dict] = {}
    edges: list[dict] = []
    goal_node: dict[tuple, int] = {}        # (ügynök, goal_id) → az esemény id-je
    for e in store.events(run_id):
        p, kind, eid = e["payload"], e["kind"], e["id"]
        agent = p.get("agent", "main")
        if kind == "goal":
            nodes[eid] = {"id": eid, "kind": "goal", "label": _short(p.get("text")), "status": "open", "agent": agent,
                          "detail": f"goal #{p.get('goal_id')}" + (f" · {agent}" if agent != "main" else "")}
            goal_node[(agent, p.get("goal_id"))] = eid
        elif kind == "delegate":
            nodes[eid] = {"id": eid, "kind": "delegate", "agent": p.get("to"),
                          "label": _short(f"{p.get('to')}: {p.get('task')}"),
                          "detail": f"{p.get('model')} · {p.get('hosts')} hosts · USD {p.get('budget_usd')}"}
        elif kind == "goal_closed":
            gid = goal_node.get((agent, p.get("goal_id")))
            if gid in nodes:
                nodes[gid]["status"] = "closed"
                nodes[gid]["result"] = _short(p.get("result"), 300)
            continue                         # nem külön csomópont
        elif kind == "tool_call":
            res = p.get("result") or {}
            detail = ", ".join(f"{k}: {v}" for k, v in res.items()) if res else ""
            nodes[eid] = {"id": eid, "kind": "tool_call", "label": f"{p.get('tool')}: {_short(p.get('intent'), 70)}",
                          "detail": _short(detail, 200), "error": "error" in res, "agent": agent}
        elif kind == "finding":
            nodes[eid] = {"id": eid, "kind": "finding", "severity": p.get("severity"), "agent": agent,
                          "label": _short(f"{p.get('host')}: {p.get('title')}"), "detail": _short(p.get("evidence"), 300)}
        else:
            continue
        if e["parent"] in nodes:
            edges.append({"from": e["parent"], "to": eid})
    return {"nodes": list(nodes.values()), "edges": edges, "agents": agents(store, run_id)}


def agents(store: Store, run_id: str, events: list | None = None) -> list[dict]:
    """Ügynök-lista a felülethez: ki dolgozik, min (épp futó eszközhívások célpontokkal), mennyit költött,
    hány hívás/lelet/cél, és az utolsó döntése. A tervező a „main”, az alagensek w1, w2, …"""
    run = store.get_run(run_id) or {}
    out: dict[str, dict] = {"main": {"name": "main", "role": "lead", "model": run.get("model"), "task": None,
                                     "hosts": [], "host_count": 0, "budget_usd": run.get("budget_usd"),
                                     "spent_usd": 0.0, "state": "working", "running": [], "tools": 0,
                                     "findings": 0, "goals_open": 0, "goals_closed": 0, "last_decision": None,
                                     "last_tool": None, "started": run.get("started"), "ended": None, "report": None}}
    for e in events if events is not None else store.events(run_id):
        p, kind, ts = e["payload"], e["kind"], e["ts"]
        a = out.get(p.get("agent", "main"))
        if kind == "delegate":
            out[p.get("to")] = {**out["main"], "name": p.get("to"), "role": "worker", "model": p.get("model"),
                                "task": _short(p.get("task"), 240), "hosts": p.get("host_list") or [],
                                "host_count": p.get("hosts") or 0, "budget_usd": p.get("budget_usd"),
                                "spent_usd": 0.0, "running": [], "started": ts, "ended": None,
                                "last_decision": None, "last_tool": None, "report": None}
            continue
        if a is None:
            continue
        if kind == "tool_start":
            a["running"].append({"tool": p.get("tool"), "intent": _short(p.get("intent"), 120),
                                 "targets": p.get("targets") or [], "n_targets": p.get("n_targets") or 0, "since": ts})
        elif kind == "tool_call":
            a["tools"] += 1
            a["last_tool"] = {"tool": p.get("tool"), "intent": _short(p.get("intent"), 120), "at": ts}
            i = next((k for k, r in enumerate(a["running"]) if r["tool"] == p.get("tool")), None)
            if i is not None:
                a["running"].pop(i)
        elif kind == "finding":
            a["findings"] += 1
        elif kind == "goal":
            a["goals_open"] += 1
        elif kind == "goal_closed":
            a["goals_open"] -= 1
            a["goals_closed"] += 1
        elif kind == "decision":
            a["last_decision"] = {"text": _short(p.get("text"), 280), "next": p.get("next") or [], "at": ts}
        elif kind == "cost":
            a["spent_usd"] = round(a["spent_usd"] + (p.get("usd") or 0), 4)
        elif kind == "stop" and a["name"] == "main":
            a["state"], a["ended"] = "done", ts
        elif kind == "delegate_done":
            w = out.get(p.get("to"))
            if w:
                w.update(state="error" if p.get("status") == "error" else "done", ended=ts, running=[],
                         spent_usd=p.get("spent_usd", w["spent_usd"]), report=_short(p.get("report"), 600))
    if run.get("status") not in (None, "running"):         # lezárt futás: senki nem dolgozik már
        for a in out.values():
            if a["state"] == "working":
                a["state"], a["running"] = "done", []
            a["ended"] = a["ended"] or run.get("finished")
    return list(out.values())
