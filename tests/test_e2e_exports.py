"""Végponttól végpontig (Codex #20): FastAPI TestClient -> klasszikus scan mockolt hálózattal (DNS, TCP/port, TLS, HTTP)
-> adatbázis -> minden export (JSON, MD, HTML, PDF, XLSX, CSV). Ugyanez egy AI-run rekordra, LLM nélkül, a tárolt
eseményekből. Azt nézi, hogy a posture, a PQ, a takeover, az API-leltár és a lefedettség megjelenik a kimenetekben.
Csak example.com / 192.0.2.x; hálózat nincs."""
import io
import json
import os
import socket
import tempfile
import time
import unittest
import zipfile
from unittest import mock

_TMP = tempfile.TemporaryDirectory()
os.environ["RECON_DATA"] = _TMP.name
os.environ["RECON_VULNDB_AUTO"] = "0"

from fastapi.testclient import TestClient  # noqa: E402

from app import apiinv, enrich, favicon, main, oidccheck, pqscan, sources, vulncheck  # noqa: E402
from app import engine as eng  # noqa: E402
from app import netchecks as nc  # noqa: E402
from app.airecon import coverage as cov  # noqa: E402
from app.airecon.store import Store  # noqa: E402

IPS = {"example.com": "192.0.2.10", "shop.example.com": "192.0.2.11", "blog.example.com": None}
TXT = {
    "example.com": ["v=spf1 mx -all"],
    "_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
}
PQ = {"port": 443, "verdict": "classical", "auth": "ok", "kex": {"group": "x25519", "tls": "1.3"},
      "cert": {"key_alg": "RSA", "key_bits": 2048, "sig_alg": "sha256WithRSAEncryption"}}


async def fake_dns(name, qtype, *a, **k):
    name = name.rstrip(".").lower()
    if name == "blog.example.com" and qtype == "CNAME":
        return 0, ["ghost.example-pages.github.io."]
    if name.endswith("github.io"):
        return 3, []                                           # a CNAME-cél nem létezik
    if qtype == "A" and name.endswith("example.com"):
        return 0, [IPS.get(name) or "192.0.2.99"]
    if qtype == "MX" and name == "example.com":
        return 0, ["10 mail.example.com"]
    if qtype == "NS" and name == "example.com":
        return 0, ["ns1.example.com"]
    if qtype == "TXT":
        return 0, TXT.get(name, [])
    return 0, []


async def fake_gather(domain, client, report=None):
    if report is not None:
        report.update({"example": {"status": "ok", "n": 3}})
    return {"example.com", "shop.example.com", "blog.example.com"}, {}


_REAL_GAI = socket.getaddrinfo


def fake_gai(host, port, *a, **k):
    if host not in IPS:
        if host.endswith("example.com"):
            raise socket.gaierror(socket.EAI_NONAME, "nx")
        return _REAL_GAI(host, port, *a, **k)      # IP-literál (pl. az indulási önteszt loopback-je)
    ip = IPS.get(host)
    if not ip:
        raise socket.gaierror(socket.EAI_NONAME, "nx")
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port or 0))]


async def _none(*a, **k):
    return None


async def fake_asn(ip):
    return {"asn": 64500, "org": "Example Hosting", "cc": "HU"}


async def fake_scan_host(self, host, ips, only_ports=None):
    if host != "shop.example.com":
        return []
    return [{"port": 443, "name": "https", "expected": True, "tech": ["nginx"], "ip": ips[0],
             "http": {"status": 200, "title": "Shop", "server": "nginx", "tech": ["nginx"]},
             "tls": {"cn": "shop.example.com", "sans": ["shop.example.com"]}}]


async def fake_assess_port(host, ip, port, ports, timeout=6.0):
    return dict(PQ)


async def fake_api_host(client, d, timeout=8.0):
    if d["host"] != "shop.example.com":
        return None
    return {"host": d["host"], "endpoints": 12, "write_ops": 4, "unauth_write_ops": 1, "auth_signals": ["openapi:none"],
            "openapi": {"paths": 12}}


class _Base(unittest.TestCase):
    def _check_xlsx(self, data: bytes):
        self.assertTrue(zipfile.ZipFile(io.BytesIO(data)).namelist())
        import openpyxl
        wb = openpyxl.load_workbook(io.BytesIO(data))
        txt = " ".join(str(c.value) for ws in wb for row in ws.iter_rows() for c in row if c.value is not None)
        return txt


class ClassicE2ETest(_Base):
    @classmethod
    def setUpClass(cls):
        cls.patches = [
            mock.patch.object(nc, "dns_query", fake_dns),
            mock.patch.object(sources, "gather", fake_gather),
            mock.patch.object(enrich, "detect_wildcard", lambda d: _ret(set())),
            mock.patch.object(enrich, "reverse_dns", _none),
            mock.patch.object(enrich, "asn_lookup", fake_asn),
            mock.patch.object(socket, "getaddrinfo", fake_gai),
            mock.patch.object(eng, "is_public", lambda ip: True),
            mock.patch.object(eng, "scannable", lambda ip, allow=False: True),
            mock.patch.object(eng.Engine, "_scan_host", fake_scan_host),
            mock.patch.object(pqscan, "assess_port", fake_assess_port),
            mock.patch.object(vulncheck, "exposed_checks", lambda *a, **k: _ret([])),
            mock.patch.object(oidccheck, "app_findings", lambda *a, **k: _ret([])),
            mock.patch.object(favicon, "fetch", lambda *a, **k: _ret(None)),
            mock.patch.object(eng.Engine, "_confirm_takeover", lambda *a, **k: _ret(None)),
            mock.patch.object(apiinv, "host_inventory", fake_api_host),
        ]
        # addClassCleanup: ha a setUpClass elbukik (pl. 429), a tearDownClass nem fut – a mockok (hamis DNS,
        # `scannable` → True) akkor is kikapcsolódnak, különben a teszt-folyamat többi tesztjét rontanák el
        for p in cls.patches:
            p.start()
            cls.addClassCleanup(p.stop)
        cls.cm = TestClient(main.app)
        cls.c = cls.cm.__enter__()
        cls.addClassCleanup(cls.cm.__exit__, None, None, None)
        r = cls.c.post("/api/scan", json={"domain": "example.com"})
        assert r.status_code == 200, r.text
        cls.sid = r.json()["id"]
        cls._wait(lambda s: s["status"] == "done", "passive")
        assert cls.c.post(f"/api/scan/{cls.sid}/active", json={"ports": "service"}).status_code == 200
        cls._wait(lambda s: s.get("active_status") == "done", "active")
        assert cls.c.post(f"/api/scan/{cls.sid}/ext/api", json={}).status_code == 200
        cls._wait(lambda s: ((s.get("ext") or {}).get("api") or {}).get("status") == "done", "api")

    @classmethod
    def _wait(cls, ok, what, timeout=20):
        end = time.time() + timeout
        while time.time() < end:
            s = main.db.get_scan(cls.sid)
            if ok(s):
                return
            if s["status"] == "error":
                raise AssertionError(f"{what}: {s.get('error')}")
            time.sleep(0.1)
        raise AssertionError(f"{what} timeout: {s}")

    def test_database_state(self):
        s = main.db.get_scan(self.sid)
        hosts = {h["host"]: h for h in main.db.hosts(self.sid)}
        self.assertEqual(set(hosts), {"example.com", "shop.example.com", "blog.example.com"})
        self.assertEqual(s["posture"]["mail"]["dmarc"]["state"], "enforced")
        self.assertTrue(hosts["blog.example.com"]["takeover"]["service"] == "GitHub Pages")
        self.assertEqual(hosts["shop.example.com"]["pq"]["verdict"], "classical")
        self.assertEqual(s["ext"]["api"]["result"]["unauth_write_ops_total"], 1)

    def test_json(self):
        r = self.c.get(f"/api/export/{self.sid}.json")
        self.assertEqual(r.status_code, 200)
        j = r.json()
        self.assertTrue(j["dns_posture_assessment"])
        self.assertTrue(any(a["area"].lower().startswith("dmarc") for a in j["dns_posture_assessment"]))
        blob = json.dumps(j)
        self.assertIn("GitHub Pages", blob)
        self.assertIn("quantum", blob)
        self.assertIn("x25519", blob)
        # megjegyzés: a build_json jelenleg nem tartalmazza a `scans.ext` (bővített felderítés / API-leltár) blokkot

    def test_markdown(self):
        md = self.c.get(f"/api/export/{self.sid}.md").text
        for needle in ("DMARC", "GitHub Pages", "Kvantum-reziliencia", "API-leltár", "shop.example.com"):
            self.assertIn(needle, md)

    def test_html_hu_and_en(self):
        for lang, needles in (("hu", ("API-leltár", "GitHub Pages")), ("en", ("API inventory", "GitHub Pages"))):
            h = self.c.get("/report", params={"id": self.sid, "lang": lang})
            self.assertEqual(h.status_code, 200)
            for n in needles:
                self.assertIn(n, h.text, (lang, n))
            self.assertIn("DMARC", h.text)
            self.assertIn("x25519", h.text)

    def test_pdf_xlsx_csv(self):
        for lang in ("hu", "en"):
            r = self.c.get(f"/api/export/{self.sid}.pdf", params={"lang": lang})
            self.assertEqual(r.status_code, 200)
            self.assertTrue(r.content.startswith(b"%PDF"))
            self.assertGreater(len(r.content), 2000)
        x = self.c.get(f"/api/export/{self.sid}.xlsx")
        self.assertEqual(x.status_code, 200)
        txt = self._check_xlsx(x.content)
        self.assertIn("shop.example.com", txt)
        c = self.c.get(f"/api/export/{self.sid}.csv")
        self.assertEqual(c.status_code, 200)
        self.assertIn("blog.example.com", c.text)
        self.assertIn("takeover:GitHub Pages", c.text)


async def _ret(v):
    return v


class AIRunE2ETest(_Base):
    """AI-run rekord (hosztok, posture, események, lefedettség) a tárolóból, LLM nélkül, minden exporton át."""
    RID = "ai-e2e0001"

    @classmethod
    def setUpClass(cls):
        cls.cm = TestClient(main.app)
        cls.c = cls.cm.__enter__()
        db = main.db
        rid = cls.RID
        db.create_scan(rid, "example.com", {"target_kind": "domain"})
        db.set_status(rid, "done")
        db.upsert_host(rid, "example.com", {"ips": ["192.0.2.10"], "alive": True, "resolve": "ok", "ips_info": [], "scope": "active_allowed",
                                           "ports": [], "scanned": False})
        db.upsert_host(rid, "shop.example.com", {
            "ips": ["192.0.2.11"], "alive": True, "resolve": "ok", "ips_info": [], "scope": "active_allowed", "scanned": True,
            "ports": [{"port": 443, "name": "https", "http": {"status": 200, "title": "Shop"}, "tls": {"cn": "shop.example.com"}}],
            "pq": dict(PQ), "cve": [], "svc": [], "disco": []})
        db.upsert_host(rid, "blog.example.com", {
            "ips": [], "alive": False, "resolve": "cname_only", "cname": "ghost.example-pages.github.io", "ips_info": [],
            "takeover": {"service": "GitHub Pages", "cname": "ghost.example-pages.github.io", "status": "likely_claimable",
                         "evidence": "target does not resolve", "dangling": True}})
        posture = {"mx": ["10 mail.example.com"], "spf": "v=spf1 mx -all", "spf_ok": True,
                   "dmarc": "v=DMARC1; p=reject", "dmarc_ok": True, "dkim": [], "dnssec": False,
                   "mail": {"v": 1, "spf": {}, "dmarc": {"state": "enforced"}, "dkim": [], "mta_sts": {}, "tls_rpt": {},
                            "items": [{"id": "dmarc", "level": "ok", "hu": "DMARC kikényszerített (p=reject)",
                                       "en": "DMARC enforced (p=reject)"}]}}
        db.set_posture(rid, posture)
        db.set_ext(rid, "api", {"status": "done", "result": {
            "checked": 2, "hosts_with_api": 1, "endpoints_total": 12, "write_ops_total": 4, "unauth_write_ops_total": 1,
            "hosts": [{"host": "shop.example.com", "auth_signals": ["openapi:none"], "endpoints": 12, "write_ops": 4,
                       "unauth_write_ops": 1}]}})
        st = Store(db)
        st.create_run(rid, rid, ["example.com"], "claude-test", 1.0, {}, "auth")
        st.event(rid, "tool_call", {"tool": "dns_email_posture", "input": {"domain": "example.com"}, "evidence_id": "E1",
                                    "result": {"findings": []}})
        st.event(rid, "finding", {"severity": "high", "host": "blog.example.com", "title": "Dangling CNAME to GitHub Pages",
                                  "evidence": "Target does not resolve.", "evidence_ids": ["E1"]})
        c = cov.Coverage(db, rid, ["example.com"])
        c.set_domain("example.com", posture=posture)
        m = c.live(db.hosts(rid))
        st.update_run(rid, status="done", finished=int(time.time()), summary="# Summary\n\nOne dangling CNAME was found.",
                      spent_usd=0.12, coverage={"matrix": {**m, "final": True}})

    @classmethod
    def tearDownClass(cls):
        cls.cm.__exit__(None, None, None)

    def test_all_exports(self):
        sid = self.RID
        j = self.c.get(f"/api/export/{sid}.json").json()
        blob = json.dumps(j, ensure_ascii=False)
        for needle in ("GitHub Pages", "quantum", "x25519", "ai_recon", "Dangling CNAME", "enforced"):
            self.assertIn(needle, blob, needle)
        self.assertEqual(j["dns_posture"]["mail"]["dmarc"]["state"], "enforced")
        md = self.c.get(f"/api/export/{sid}.md").text
        for needle in ("AI Recon", "Dangling CNAME", "Lefedettség", "posture", "API-leltár", "GitHub Pages"):
            self.assertIn(needle, md, needle)
        for lang in ("hu", "en"):
            h = self.c.get("/report", params={"id": sid, "lang": lang}).text
            for needle in ("Dangling CNAME", "ai-cov", "GitHub Pages", "x25519"):
                self.assertIn(needle, h, (lang, needle))
        for focus in ("full", "ai"):
            r = self.c.get(f"/api/export/{sid}.pdf", params={"lang": "en", "focus": focus})
            self.assertEqual(r.status_code, 200, focus)
            self.assertTrue(r.content.startswith(b"%PDF"))
        self.assertIn("shop.example.com", self._check_xlsx(self.c.get(f"/api/export/{sid}.xlsx").content))
        self.assertEqual(self.c.get(f"/api/export/{sid}.csv").status_code, 200)

    def test_coverage_matrix_reflects_posture(self):
        m = Store(main.db).get_run(self.RID)["coverage"]["matrix"]
        cells = {r["host"]: r["cells"] for r in m["rows"]}
        self.assertEqual(cells["example.com"]["posture"], "done")
        self.assertEqual(cells["shop.example.com"]["posture"], "n_a")
        self.assertEqual(cells["blog.example.com"]["cve"], "n_a")


if __name__ == "__main__":
    unittest.main()
