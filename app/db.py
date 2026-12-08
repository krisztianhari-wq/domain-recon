"""SQLite tár: vizsgálatok (scans) és eredmény-hostok (results). WAL, egyszálú íróval.

Egy scan = egy domain feltérképezése adott opciókkal. A hostok JSON-ként tárolódnak
(IP-k, DNS, nyitott portok ujjlenyomattal) – a listázás/él-nézet olvasó.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans(
  id        TEXT PRIMARY KEY,
  domain    TEXT NOT NULL,
  opts      TEXT NOT NULL,
  status    TEXT NOT NULL,          -- (passzív) queued|running|done|error|canceled
  stage     TEXT,
  note      TEXT,                   -- nem-fatális figyelmeztetés (pl. host-korlát miatti csonkolás)
  done      INTEGER DEFAULT 0,
  total     INTEGER DEFAULT 0,
  error     TEXT,
  active_status TEXT DEFAULT 'none', -- none|queued|running|done|error|canceled
  active_stage  TEXT,
  active_done   INTEGER DEFAULT 0,
  active_total  INTEGER DEFAULT 0,
  cve_status TEXT DEFAULT 'none',    -- külön indítható CVE/verzió-vizsgálat: none|queued|running|done|error|canceled
  cve_stage  TEXT,
  cve_done   INTEGER DEFAULT 0,
  cve_total  INTEGER DEFAULT 0,
  sub_status TEXT DEFAULT 'none',    -- domain-leltár: külön indítható aldomén-felderítés (CT): none|queued|running|done|error|canceled
  sub_stage  TEXT,
  sub_done   INTEGER DEFAULT 0,
  sub_total  INTEGER DEFAULT 0,
  svc_status TEXT DEFAULT 'none',    -- külön indítható kitett-eszköz-felderítés (AI/low-code/monitoring): none|queued|running|done|error|canceled
  svc_stage  TEXT,
  svc_done   INTEGER DEFAULT 0,
  svc_total  INTEGER DEFAULT 0,
  disco_status TEXT DEFAULT 'none',  -- content discovery (célzott útfelderítés): none|queued|running|done|error|canceled
  disco_stage  TEXT,
  disco_done   INTEGER DEFAULT 0,
  disco_total  INTEGER DEFAULT 0,
  seo_status TEXT DEFAULT 'none',    -- külön indítható SEO / AI-láthatóság fázis: none|queued|running|done|error|canceled
  seo_stage  TEXT,
  seo_done   INTEGER DEFAULT 0,
  seo_total  INTEGER DEFAULT 0,
  seo       TEXT,                   -- JSON: SEO-eredmény (webhelyenként, domain-szintű)
  posture   TEXT,                   -- JSON: apex DNS-posture (MX/NS/SPF/DMARC/CAA/DKIM)
  wildcard  TEXT,                   -- JSON: wildcard-IP-k
  n_hosts   INTEGER DEFAULT 0,
  n_live    INTEGER DEFAULT 0,
  n_ports   INTEGER DEFAULT 0,
  created   INTEGER NOT NULL,
  started   INTEGER,
  finished  INTEGER
);
CREATE TABLE IF NOT EXISTS results(
  scan_id   TEXT NOT NULL,
  host      TEXT NOT NULL,
  data      TEXT NOT NULL,          -- JSON: {ips, dns, alive, source, ports:[...], ...}
  PRIMARY KEY (scan_id, host)
);
CREATE INDEX IF NOT EXISTS results_scan ON results(scan_id);
CREATE TABLE IF NOT EXISTS access_log(       -- csak hozzáfűzhető: ki mit nyitott meg / töltött le (törlés csak a megőrzési idő után)
  id     INTEGER PRIMARY KEY AUTOINCREMENT,
  ts     INTEGER NOT NULL,
  email  TEXT NOT NULL,
  action TEXT NOT NULL,             -- view | report | download | hide | unhide | delete
  target TEXT NOT NULL,             -- scan- vagy AI-futás azonosító
  domain TEXT,
  format TEXT
);
CREATE INDEX IF NOT EXISTS access_log_ts ON access_log(ts);
"""

ACCESS_DEDUP = 600                   # azonos (felhasználó, művelet, cél, formátum) 10 percen belül egy sor
ACCESS_KEEP = 365 * 86400


class DB:
    def __init__(self, path: str):
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self._cx = sqlite3.connect(path, check_same_thread=False)
        self._cx.row_factory = sqlite3.Row
        self._cx.execute("PRAGMA journal_mode=WAL")
        self._cx.execute("PRAGMA synchronous=NORMAL")
        self._cx.execute("PRAGMA busy_timeout=5000")
        self._cx.executescript(SCHEMA)
        self._migrate()
        self._cx.commit()
        self._last_prune = 0.0
        self.prune_access()

    def _migrate(self):
        """Hiányzó oszlopok pótlása régebbi adatbázisban (idempotens)."""
        have = {r["name"] for r in self._cx.execute("PRAGMA table_info(scans)").fetchall()}
        add = {
            "note": "TEXT", "active_status": "TEXT DEFAULT 'none'", "active_stage": "TEXT",
            "active_done": "INTEGER DEFAULT 0", "active_total": "INTEGER DEFAULT 0",
            "posture": "TEXT", "wildcard": "TEXT",
            "cve_status": "TEXT DEFAULT 'none'", "cve_stage": "TEXT",
            "cve_done": "INTEGER DEFAULT 0", "cve_total": "INTEGER DEFAULT 0",
            "sub_status": "TEXT DEFAULT 'none'", "sub_stage": "TEXT",
            "sub_done": "INTEGER DEFAULT 0", "sub_total": "INTEGER DEFAULT 0",
            "svc_status": "TEXT DEFAULT 'none'", "svc_stage": "TEXT",
            "svc_done": "INTEGER DEFAULT 0", "svc_total": "INTEGER DEFAULT 0",
            "disco_status": "TEXT DEFAULT 'none'", "disco_stage": "TEXT",
            "disco_done": "INTEGER DEFAULT 0", "disco_total": "INTEGER DEFAULT 0",
            "seo_status": "TEXT DEFAULT 'none'", "seo_stage": "TEXT",
            "seo_done": "INTEGER DEFAULT 0", "seo_total": "INTEGER DEFAULT 0", "seo": "TEXT",
            "lk_status": "TEXT DEFAULT 'none'", "lk_done": "INTEGER DEFAULT 0", "lk_total": "INTEGER DEFAULT 0",
            "lookalike": "TEXT", "ext": "TEXT", "started_by": "TEXT", "sources": "TEXT",
        }
        for col, decl in add.items():
            if col not in have:
                self._cx.execute(f"ALTER TABLE scans ADD COLUMN {col} {decl}")

    # ---- hozzáférési napló ----
    def log_access(self, email: str | None, action: str, target: str, domain: str | None = None,
                   fmt: str | None = None) -> bool:
        """Hozzáfűz egy sort (10 percen belüli azonos esemény nem ad újat). E-mail nélkül (helyi használat) nem naplóz."""
        if not email or not target:
            return False
        now = int(time.time())
        last = self._cx.execute(
            "SELECT ts FROM access_log WHERE email=? AND action=? AND target=? AND COALESCE(format,'')=? ORDER BY id DESC LIMIT 1",
            (email, action, target, fmt or "")).fetchone()
        if last and now - last["ts"] < ACCESS_DEDUP:
            return False
        self._cx.execute("INSERT INTO access_log(ts,email,action,target,domain,format) VALUES(?,?,?,?,?,?)",
                         (now, email, action, target[:80], (domain or "")[:253] or None, fmt))
        self._cx.commit()
        if time.time() - self._last_prune > 3600:
            self.prune_access()
        return True

    def prune_access(self) -> None:
        """A megőrzési időnél (365 nap) régebbi sorok törlése – az egyetlen törlés a naplón."""
        self._last_prune = time.time()
        self._cx.execute("DELETE FROM access_log WHERE ts < ?", (int(time.time()) - ACCESS_KEEP,))
        self._cx.commit()

    # ---- scans ----
    def create_scan(self, scan_id: str, domain: str, opts: dict, started_by: str | None = None) -> None:
        self._cx.execute(
            "INSERT INTO scans(id,domain,opts,status,stage,created,started_by) VALUES(?,?,?,?,?,?,?)",
            (scan_id, domain, json.dumps(opts), "queued", "queued", int(time.time()), started_by),
        )
        self._cx.commit()

    _STATUS_COLS = {"stage", "done", "total", "error", "n_hosts", "n_live", "n_ports", "started", "finished",
                    "note", "active_status", "active_stage", "active_done", "active_total",
                    "cve_status", "cve_stage", "cve_done", "cve_total",
                    "sub_status", "sub_stage", "sub_done", "sub_total",
                    "svc_status", "svc_stage", "svc_done", "svc_total",
                    "disco_status", "disco_stage", "disco_done", "disco_total",
                    "seo_status", "seo_stage", "seo_done", "seo_total"}

    def set_status(self, scan_id: str, status: str, **fields) -> None:
        cols, vals = ["status"], [status]
        if status == "running" and "started" not in fields:
            fields["started"] = int(time.time())
        if status in ("done", "error", "canceled"):
            fields["finished"] = int(time.time())
        for k, v in fields.items():
            if k not in self._STATUS_COLS:            # fehérlista: csak ismert oszlopnév kerülhet a SQL-be
                raise ValueError(f"ismeretlen oszlop: {k}")
            cols.append(k)
            vals.append(v)
        vals.append(scan_id)
        self._cx.execute(f"UPDATE scans SET {','.join(c+'=?' for c in cols)} WHERE id=?", vals)
        self._cx.commit()

    def set_note(self, scan_id: str, note: str) -> None:
        self._cx.execute("UPDATE scans SET note=? WHERE id=?", (note, scan_id))
        self._cx.commit()

    def add_note(self, scan_id: str, note: str) -> None:
        """Megjegyzés hozzáfűzése (a meglévőt nem írja felül)."""
        r = self._cx.execute("SELECT note FROM scans WHERE id=?", (scan_id,)).fetchone()
        old = (r["note"] if r else "") or ""
        if note and note not in old:
            self.set_note(scan_id, f"{old} | {note}" if old else note)

    def set_sources(self, scan_id: str, base: str, report: dict) -> None:
        """Passzív források állapota domainenként: {domain: {forrás: {status, n, error}}} (domainenként felülírva)."""
        r = self._cx.execute("SELECT sources FROM scans WHERE id=?", (scan_id,)).fetchone()
        cur = json.loads(r["sources"]) if r and r["sources"] else {}
        cur[base] = report
        self._cx.execute("UPDATE scans SET sources=? WHERE id=?", (json.dumps(cur), scan_id))
        self._cx.commit()

    def set_progress(self, scan_id: str, stage: str, done: int, total: int) -> None:
        self._cx.execute("UPDATE scans SET stage=?,done=?,total=? WHERE id=?", (stage, done, total, scan_id))
        self._cx.commit()

    def set_active_progress(self, scan_id: str, stage: str, done: int, total: int) -> None:
        self._cx.execute("UPDATE scans SET active_stage=?,active_done=?,active_total=? WHERE id=?",
                         (stage, done, total, scan_id))
        self._cx.commit()

    def set_cve_progress(self, scan_id: str, stage: str, done: int, total: int) -> None:
        self._cx.execute("UPDATE scans SET cve_stage=?,cve_done=?,cve_total=? WHERE id=?",
                         (stage, done, total, scan_id))
        self._cx.commit()

    def set_sub_progress(self, scan_id: str, stage: str, done: int, total: int) -> None:
        self._cx.execute("UPDATE scans SET sub_stage=?,sub_done=?,sub_total=? WHERE id=?",
                         (stage, done, total, scan_id))
        self._cx.commit()

    def set_svc_progress(self, scan_id: str, stage: str, done: int, total: int) -> None:
        self._cx.execute("UPDATE scans SET svc_stage=?,svc_done=?,svc_total=? WHERE id=?",
                         (stage, done, total, scan_id))
        self._cx.commit()

    def set_disco_progress(self, scan_id: str, stage: str, done: int, total: int) -> None:
        self._cx.execute("UPDATE scans SET disco_stage=?,disco_done=?,disco_total=? WHERE id=?",
                         (stage, done, total, scan_id))
        self._cx.commit()

    def set_seo_progress(self, scan_id: str, stage: str, done: int, total: int) -> None:
        self._cx.execute("UPDATE scans SET seo_stage=?,seo_done=?,seo_total=? WHERE id=?",
                         (stage, done, total, scan_id))
        self._cx.commit()

    def set_ext(self, scan_id: str, kind: str, data: dict) -> None:
        """Bővített felderítés (cloud / code / related) eredménye fajtánként: {kind: {status, result|error, ...}}."""
        r = self._cx.execute("SELECT ext FROM scans WHERE id=?", (scan_id,)).fetchone()
        ext = json.loads(r["ext"]) if r and r["ext"] else {}
        ext[kind] = data
        self._cx.execute("UPDATE scans SET ext=? WHERE id=?", (json.dumps(ext), scan_id))
        self._cx.commit()

    def set_lookalike(self, scan_id: str, data: dict | None, status: str, done: int = 0, total: int = 0) -> None:
        self._cx.execute("UPDATE scans SET lookalike=COALESCE(?, lookalike), lk_status=?, lk_done=?, lk_total=? WHERE id=?",
                         (json.dumps(data) if data is not None else None, status, done, total, scan_id))
        self._cx.commit()

    def set_seo(self, scan_id: str, seo: dict) -> None:
        self._cx.execute("UPDATE scans SET seo=? WHERE id=?", (json.dumps(seo), scan_id))
        self._cx.commit()

    def set_posture(self, scan_id: str, posture: dict) -> None:
        self._cx.execute("UPDATE scans SET posture=? WHERE id=?", (json.dumps(posture), scan_id))
        self._cx.commit()

    def set_wildcard(self, scan_id: str, ips: list) -> None:
        self._cx.execute("UPDATE scans SET wildcard=? WHERE id=?", (json.dumps(ips), scan_id))
        self._cx.commit()

    def set_counts(self, scan_id: str, n_hosts: int, n_live: int, n_ports: int) -> None:
        self._cx.execute("UPDATE scans SET n_hosts=?,n_live=?,n_ports=? WHERE id=?",
                         (n_hosts, n_live, n_ports, scan_id))
        self._cx.commit()

    def get_scan(self, scan_id: str) -> dict | None:
        r = self._cx.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        if not r:
            return None
        d = dict(r)
        d["opts"] = json.loads(d["opts"])
        d["posture"] = json.loads(d["posture"]) if d.get("posture") else None
        d["wildcard"] = json.loads(d["wildcard"]) if d.get("wildcard") else []
        d["seo"] = json.loads(d["seo"]) if d.get("seo") else None
        d["lookalike"] = json.loads(d["lookalike"]) if d.get("lookalike") else None
        d["ext"] = json.loads(d["ext"]) if d.get("ext") else {}
        d["sources"] = json.loads(d["sources"]) if d.get("sources") else {}
        return d

    def recent_scans(self, limit: int = 40) -> list[dict]:
        rows = self._cx.execute(
            "SELECT id,domain,status,active_status,cve_status,n_hosts,n_live,n_ports,created,finished,started_by FROM scans "
            "ORDER BY created DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def latest_classic_scan(self, domain: str, max_age_s: float) -> dict | None:
        """A domain legfrissebb lezárt klasszikus (nem AI Recon) vizsgálata, ha nem régebbi `max_age_s`-nél."""
        r = self._cx.execute(
            "SELECT id, created FROM scans WHERE domain=? AND substr(id,1,3)<>'ai-' AND status='done' AND created>=? "
            "ORDER BY created DESC LIMIT 1", (domain, time.time() - max_age_s)).fetchone()
        return dict(r) if r else None

    def delete_scan(self, scan_id: str) -> None:
        self._cx.execute("DELETE FROM results WHERE scan_id=?", (scan_id,))
        self._cx.execute("DELETE FROM scans WHERE id=?", (scan_id,))
        self._cx.commit()

    def prune(self, keep: int = 60) -> None:
        """Legfeljebb `keep` scan marad; a régebbiek (eredményestül) törlődnek."""
        old = self._cx.execute(
            "SELECT id FROM scans ORDER BY created DESC LIMIT -1 OFFSET ?", (keep,)).fetchall()
        for r in old:
            self.delete_scan(r["id"])

    # ---- results ----
    def upsert_host(self, scan_id: str, host: str, data: dict) -> None:
        self._cx.execute(
            "INSERT INTO results(scan_id,host,data) VALUES(?,?,?) "
            "ON CONFLICT(scan_id,host) DO UPDATE SET data=excluded.data",
            (scan_id, host, json.dumps(data)))
        self._cx.commit()

    def update_host_fields(self, scan_id: str, host: str, fields: dict) -> None:
        """Csak a megadott mezők felülírása (a host többi mezője marad) – így két párhuzamosan futó fázis
        (pl. aktív + kitett eszközök) nem írja felül egymás eredményét."""
        r = self._cx.execute("SELECT data FROM results WHERE scan_id=? AND host=?", (scan_id, host)).fetchone()
        data = json.loads(r["data"]) if r else {}
        data.update(fields)
        data.pop("host", None)
        self.upsert_host(scan_id, host, data)

    def hosts(self, scan_id: str) -> list[dict]:
        rows = self._cx.execute("SELECT host,data FROM results WHERE scan_id=? ORDER BY host", (scan_id,)).fetchall()
        out = []
        for r in rows:
            d = json.loads(r["data"])
            d["host"] = r["host"]
            out.append(d)
        return out

    def close(self) -> None:
        try:
            self._cx.close()
        except Exception:  # noqa: BLE001
            pass
