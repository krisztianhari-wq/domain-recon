"""AI Recon felderítési gráf: cél → eszközhívás (szándék) → találat, az ai_events naplóból.
Alagenseknél: cél → delegálás (alagens) → az alagens céljai → hívások/találatok; a cél-azonosító ügynökönként él.

Kimenet: {"nodes": [{id, kind, label, detail, status?, severity?}], "edges": [{"from", "to"}]} – a felület (M4)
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
    return {"nodes": list(nodes.values()), "edges": edges}
