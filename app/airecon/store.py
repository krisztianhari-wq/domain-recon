"""AI Recon futások és eseménynapló (ugyanabban az SQLite-ban, mint a scanek).

ai_runs   – egy futás: seedek, modell, keret, elköltött összeg, állapot, összefoglaló, engedély-nyilatkozat.
ai_events – minden lépés időrendben: goal | goal_closed | note | tool_call | finding | refusal | cost | stop | summary.
            A `parent` egy korábbi esemény id-je (cél → eszközhívás → találat), ebből épül a felderítési gráf.
"""
from __future__ import annotations

import json
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS ai_runs(
  id            TEXT PRIMARY KEY,
  scan_id       TEXT NOT NULL,
  seeds         TEXT NOT NULL,       -- JSON lista
  opts          TEXT NOT NULL,       -- JSON: max_depth, minutes, effort, …
  status        TEXT NOT NULL,       -- running | done | partial | canceled | error
  model         TEXT NOT NULL,
  budget_usd    REAL NOT NULL,
  spent_usd     REAL DEFAULT 0,
  tokens        TEXT,                -- JSON: input/output/cache_read/cache_write összesen
  authorization TEXT,                -- az indításkor elfogadott engedély-nyilatkozat szövege
  critical      INTEGER DEFAULT 0,   -- kritikus találatok száma (értesítéshez)
  started       INTEGER NOT NULL,
  finished      INTEGER,
  summary       TEXT,                -- angol vezetői összefoglaló (Markdown)
  error         TEXT,
  snapshot      TEXT,                -- JSON: hostonként él-e, megerősített portok, találatok (diffhez)
  diff          TEXT,                -- JSON: eltérés az előző futáshoz (ugyanazok a seedek)
  prev_run      TEXT,                -- az összevetett előző futás id-je
  coverage      TEXT                 -- JSON: lefedettségi jelölések + a futás végén befagyasztott host×ellenőrzés mátrix
);
CREATE TABLE IF NOT EXISTS ai_events(
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id  TEXT NOT NULL,
  ts      INTEGER NOT NULL,
  kind    TEXT NOT NULL,
  parent  INTEGER,
  payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ai_events_run ON ai_events(run_id, id);
"""

_RUN_FIELDS = {"status", "spent_usd", "tokens", "critical", "finished", "summary", "error", "snapshot", "diff", "prev_run",
               "hidden", "coverage", "opts"}
_JSON_FIELDS = ("tokens", "snapshot", "diff", "coverage")
_ADDED_COLS = {"snapshot": "TEXT", "diff": "TEXT", "prev_run": "TEXT", "hidden": "INTEGER DEFAULT 0", "started_by": "TEXT",
               "coverage": "TEXT"}   # régi adatbázis pótlása


class Store:
    def __init__(self, db):
        self.cx = db._cx
        self.cx.executescript(SCHEMA)
        have = {r[1] for r in self.cx.execute("PRAGMA table_info(ai_runs)")}
        for col, typ in _ADDED_COLS.items():
            if col not in have:
                self.cx.execute(f"ALTER TABLE ai_runs ADD COLUMN {col} {typ}")   # nosec B608 – fix nevek
        self.cx.commit()

    def create_run(self, run_id: str, scan_id: str, seeds: list[str], model: str, budget_usd: float,
                   opts: dict, authorization: str, started_by: str | None = None) -> None:
        self.cx.execute(
            "INSERT INTO ai_runs(id,scan_id,seeds,opts,status,model,budget_usd,authorization,started,started_by) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (run_id, scan_id, json.dumps(seeds), json.dumps(opts), "running", model, budget_usd,
             authorization, int(time.time()), started_by))
        self.cx.commit()

    def update_run(self, run_id: str, **fields) -> None:
        bad = set(fields) - _RUN_FIELDS
        if bad:
            raise ValueError(f"unknown ai_runs fields: {bad}")
        for k in (*_JSON_FIELDS, "opts"):
            if k in fields:
                fields[k] = json.dumps(fields[k])
        cols = ", ".join(f"{k}=?" for k in fields)
        self.cx.execute(f"UPDATE ai_runs SET {cols} WHERE id=?", (*fields.values(), run_id))  # nosec B608 – fix oszlopnevek
        self.cx.commit()

    def get_run(self, run_id: str) -> dict | None:
        r = self.cx.execute("SELECT * FROM ai_runs WHERE id=?", (run_id,)).fetchone()
        if not r:
            return None
        d = dict(r)
        for k in ("seeds", "opts", *_JSON_FIELDS):
            d[k] = json.loads(d[k]) if d.get(k) else None
        return d

    def recent_runs(self, limit: int = 30) -> list[dict]:
        rows = self.cx.execute("SELECT id FROM ai_runs ORDER BY started DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for (rid,) in rows:
            r = self.get_run(rid)
            r.pop("snapshot", None)
            out.append(r)
        return out

    def delete_run(self, run_id: str) -> None:
        """A futás és a naplója végleges törlése (a hozzá tartozó leltárt a hívó törli: `DB.delete_scan`)."""
        self.cx.execute("DELETE FROM ai_events WHERE run_id=?", (run_id,))
        self.cx.execute("DELETE FROM ai_runs WHERE id=?", (run_id,))
        self.cx.commit()

    def mark_interrupted(self) -> int:
        """Szerver-újraindításkor a „running” futásokat lezárja (a háttérfeladat nem él tovább)."""
        cur = self.cx.execute("UPDATE ai_runs SET status='error', error='interrupted by a server restart', "
                              "finished=? WHERE status='running'", (int(time.time()),))
        self.cx.commit()
        return cur.rowcount

    def previous_run(self, run_id: str) -> dict | None:
        """A legutóbbi korábbi, pillanatképpel lezárt futás ugyanazokra a seedekre (sorrendtől függetlenül)."""
        runs = self.previous_runs(run_id, 1)
        return runs[0] if runs else None

    def previous_runs(self, run_id: str, limit: int = 3) -> list[dict]:
        """A legutóbbi `limit` korábbi, pillanatképpel lezárt futás ugyanazokra a seedekre, újabb elöl."""
        cur = self.get_run(run_id)
        if not cur:
            return []
        out = []
        rows = self.cx.execute("SELECT id FROM ai_runs WHERE id<>? AND started<=? AND snapshot IS NOT NULL "
                               "AND status IN ('done','partial') ORDER BY started DESC", (run_id, cur["started"]))
        for (rid,) in rows.fetchall():
            r = self.get_run(rid)
            if sorted(r["seeds"]) == sorted(cur["seeds"]):
                out.append(r)
                if len(out) >= limit:
                    break
        return out

    def event(self, run_id: str, kind: str, payload: dict, parent: int | None = None) -> int:
        cur = self.cx.execute("INSERT INTO ai_events(run_id,ts,kind,parent,payload) VALUES(?,?,?,?,?)",
                              (run_id, int(time.time()), kind, parent, json.dumps(payload, default=str)))
        self.cx.commit()
        return cur.lastrowid

    def events(self, run_id: str, after: int = 0) -> list[dict]:
        rows = self.cx.execute("SELECT * FROM ai_events WHERE run_id=? AND id>? ORDER BY id",
                               (run_id, after)).fetchall()
        return [{**dict(r), "payload": json.loads(r["payload"])} for r in rows]
