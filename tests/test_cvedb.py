"""A vulndb-alapú CVE-illesztés (app/cvedb.py) és a hibrid összefésülés (cvescan.combine) tesztjei.
Kis, kézzel épített vulndb-vel (a vuln-feed export sémája), hálózat nélkül."""
import asyncio
import gzip
import hashlib
import io
import os
import sqlite3
import tempfile
import unittest
from unittest import mock

from app import cvedb, cveintel, cvescan

SCHEMA = """
CREATE TABLE cve(id TEXT PRIMARY KEY, score REAL, sev TEXT, cwe TEXT, kev_added TEXT, epss REAL,
  client_only INTEGER DEFAULT 0);
CREATE TABLE cpe_match(cve TEXT, vendor TEXT, product TEXT, version TEXT,
  version_start_incl TEXT, version_start_excl TEXT, version_end_incl TEXT, version_end_excl TEXT);
CREATE INDEX cpe_match_vp ON cpe_match(vendor, product);
CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT);
"""
CVES = [  # id, score, sev, kev_added, epss, client_only
    ("CVE-2021-41773", 7.5, "HIGH", "2021-11-03", 0.9999, 0),
    ("CVE-2021-42013", 9.8, "CRITICAL", "2021-11-03", 0.9996, 0),
    ("CVE-2021-40438", 9.0, "CRITICAL", "2021-12-01", 0.97, 0),
    ("CVE-2024-6387", 8.1, "HIGH", None, 0.99, 0),
    ("CVE-2023-38408", 9.8, "CRITICAL", None, 0.79, 1),
    ("CVE-2099-0001", 7.0, "HIGH", None, None, 0),
    ("CVE-2099-0002", 5.0, "MEDIUM", None, None, 0),
    ("CVE-2099-0003", 9.8, "CRITICAL", None, None, 0),
    ("CVE-2026-104935", 9.8, "CRITICAL", "2026-11-01", 0.9, 0),
]
MATCHES = [  # cve, vendor, product, version, start_incl, start_excl, end_incl, end_excl
    ("CVE-2021-41773", "apache", "http server", "2.4.49", None, None, None, None),
    ("CVE-2021-42013", "apache", "http server", "2.4.49", None, None, None, None),
    ("CVE-2021-42013", "apache", "http server", "2.4.50", None, None, None, None),
    ("CVE-2021-40438", "apache", "http server", None, None, None, "2.4.48", None),
    ("CVE-2024-6387", "openbsd", "openssh", None, "8.6", None, None, "9.8"),
    ("CVE-2023-38408", "openbsd", "openssh", None, None, None, None, "9.3"),
    ("CVE-2099-0001", "apache", "http server", None, None, None, None, None),   # „minden verzió” → kihagyjuk
    ("CVE-2099-0002", "apache", "http server", "-", None, None, None, None),    # NA → kihagyjuk
    ("CVE-2099-0003", "f5", "nginx", None, "1.0.0", None, None, "1.20.1"),     # alias: nginx:nginx → f5:nginx
    ("CVE-2026-104935", "ivanti", "connect secure", None, None, None, None, "25.1.1.2"),
]


def build_db(path, extra_cves=0):
    db = sqlite3.connect(path)
    db.executescript(SCHEMA)
    db.executemany("INSERT INTO cve(id,score,sev,kev_added,epss,client_only) VALUES(?,?,?,?,?,?)", CVES)
    db.executemany("INSERT INTO cve(id,score,sev) VALUES(?,?,?)",
                   [(f"CVE-2000-{i:05d}", 5.0, "MEDIUM") for i in range(extra_cves)])
    db.executemany("INSERT INTO cpe_match VALUES(?,?,?,?,?,?,?,?)", MATCHES)
    db.execute("INSERT INTO meta VALUES('generated','2026-12-05 00:00:00')")
    db.commit()
    db.close()


class _Tmp(unittest.TestCase):
    with_db = True

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"RECON_DATA": self.tmp.name})
        self.env.start()
        if self.with_db:
            build_db(cvedb.export_path())

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()


class MatchTest(_Tmp):
    def test_version_key_order(self):
        k = cvedb._version_key
        self.assertEqual(k("8.9p1"), ((1, 8), (1, 9), (0, "p"), (1, 1)))
        self.assertTrue(k("8.9") < k("8.9p1") < k("8.10"))

    def test_range_and_exact(self):
        ids = {f["cve"] for f in cvedb.match("apache", "http server", "2.4.49")}
        self.assertEqual(ids, {"CVE-2021-41773", "CVE-2021-42013"})       # 0001 (minden verzió) és 0002 („-”) nem
        ids = {f["cve"] for f in cvedb.match("apache", "http server", "2.4.48")}
        self.assertEqual(ids, {"CVE-2021-40438"})                          # end_incl 2.4.48
        self.assertEqual(cvedb.match("apache", "http server", "2.4.51"), [])

    def test_no_version_no_match(self):
        self.assertEqual(cvedb.match("apache", "http server", None), [])
        self.assertEqual(cvedb.match("apache", "http server", ""), [])

    def test_alias(self):
        self.assertEqual([f["cve"] for f in cvedb.match("nginx", "nginx", "1.18.0")], ["CVE-2099-0003"])

    def test_openssh_and_export_kev_epss(self):
        fs = {f["cve"]: f for f in cvedb.match("openbsd", "openssh", "8.9p1", "SSH-2.0-OpenSSH_8.9p1")}
        self.assertEqual(set(fs), {"CVE-2024-6387", "CVE-2023-38408"})
        f = fs["CVE-2024-6387"]
        self.assertEqual((f["severity"], f["method"], f["kev"], f["epss"]), ("high", "version", False, 0.99))
        for k in ("id", "title", "title_en", "evidence", "evidence_en", "cvss"):
            self.assertIn(k, f)
        self.assertEqual({f["cve"] for f in cvedb.match("openbsd", "openssh", "9.8p1")}, set())
        kev = cvedb.match("apache", "http server", "2.4.49")[0]
        self.assertTrue(kev["kev"])
        self.assertEqual(kev["kev_added"], "2021-11-03")

    def test_client_only_softened(self):
        f = {x["cve"]: x for x in cvedb.match("openbsd", "openssh", "8.9p1")}["CVE-2023-38408"]
        self.assertEqual(f["severity"], "low")
        self.assertTrue(f["client_only"])
        self.assertIn("client-side only", f["title_en"])

    def test_distro_backport(self):
        self.assertEqual(cvedb.distro_build("8.9p1", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"), "Ubuntu")
        self.assertEqual(cvedb.distro_build("2.4.49", "Apache/2.4.49 (Unix)"), None)
        f = {x["cve"]: x for x in cvedb.match("openbsd", "openssh", "8.9p1",
                                               "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10")}["CVE-2024-6387"]
        self.assertEqual((f["severity"], f["method"]), ("medium", "version-distro"))
        self.assertIn("backport", f["evidence_en"])
        kev = {x["cve"]: x for x in cvedb.match("apache", "http server", "2.4.49", "Apache/2.4.49 (Debian)")}
        self.assertEqual(kev["CVE-2021-42013"]["severity"], "critical")    # KEV-esnél nem enyhít
        self.assertEqual(kev["CVE-2021-42013"]["method"], "version-distro")
        fp = cvedb.match("apache", "http server", "2.4.49", "Ubuntu", method="fingerprint")
        self.assertTrue(all(x["method"] == "fingerprint" for x in fp))   # ujjlenyomatnál nincs disztró-enyhítés

    def test_known(self):
        self.assertEqual(cvedb.known(["CVE-2024-6387", "cve-2026-109618"], [("openbsd", "openssh")]), {"CVE-2024-6387"})
        self.assertEqual(cvedb.known(["CVE-2024-6387"], [("apache", "http server")]), set())


class HybridTest(_Tmp):
    def test_products_from_detectors(self):
        prods = []
        cvescan.version_cves("Apache/2.4.49 (Unix) OpenSSL/1.0.2k-fips", "PHP/8.1.2", prods)
        cvescan.banner_cves([{"port": 22, "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"},
                             {"port": 25, "banner": "220 mx ESMTP Exim 4.94.2"}], prods)
        self.assertIn("Unix", next(p.banner for p in prods if p.product == "php"))   # disztró-kontextus: mindkét fejléc
        got = {(p.vendor, p.product, p.version) for p in prods}
        self.assertEqual(got, {("apache", "http server", "2.4.49"), ("openssl", "openssl", "1.0.2k"),
                               ("php", "php", "8.1.2"), ("openbsd", "openssh", "8.9p1"), ("exim", "exim", "4.94.2")})
        out = []
        cvescan._confluence('<meta name="ajs-version-number" content="7.18.0">', out, prods)
        self.assertIn(("atlassian", "confluence", "7.18.0", "fingerprint"),
                      {(p.vendor, p.product, p.version, p.method) for p in prods})

    def test_dedup_vulndb_primary(self):
        prods = []
        manual = cvescan.version_cves("Apache/2.4.49 (Unix)", "", prods)
        self.assertEqual(manual[0]["cve"], "CVE-2021-42013 / CVE-2021-41773")
        out = cvescan.combine(manual, prods)
        cves = [f["cve"] for f in out]
        self.assertEqual(sorted(cves), ["CVE-2021-41773", "CVE-2021-42013"])   # egyszer, a vulndb-ből
        self.assertTrue(all(f.get("source") == "vulndb" for f in out))

    def test_manual_kept_for_nvd_gap_and_presence(self):
        php2shell = cvescan._f("php2shell", "CVE-2026-109618 / CVE-2026-109619", "critical", "t", "t", "e", "e", "version")
        ivanti = cvescan._f("ivanti-ics-104935", "CVE-2026-104935", "medium", "t", "t", "e", "e", "fingerprint")
        info = cvescan._f("gitlab", "—", "info", "t", "t", "e", "e", "fingerprint")
        stale = cvescan._f("x", "CVE-2024-6387", "medium", "t", "t", "e", "e", "version")   # a vulndb ismeri, nem illeszkedett
        ssh = [cvescan.Product("openbsd", "openssh", "9.9p1")]
        out = cvescan.combine([php2shell, ivanti, info, stale], ssh)
        self.assertEqual([f["id"] for f in out], ["php2shell", "ivanti-ics-104935", "gitlab"])
        # ugyanez a CVE, de a terméket (pl. SharePoint-build) nem illesztettük → a kézi lelet marad
        self.assertEqual([f["id"] for f in cvescan.combine([stale], [])], ["x"])

    def test_caveat_caps_severity(self):
        prods = []
        manual = cvescan.banner_cves([{"port": 22, "banner": "SSH-2.0-OpenSSH_8.9p1"}], prods)
        out = cvescan.combine(manual, prods)
        f = [x for x in out if x["cve"] == "CVE-2024-6387"]
        self.assertEqual(len(f), 1)                                  # a kézi regreSSHion-lelet nem duplikálódik
        self.assertEqual(f[0]["severity"], "medium")
        self.assertIn("glibc", f[0]["evidence_en"])
        self.assertIn("openssh-sshole", [x["id"] for x in out])     # NVD-rés: a kézi lelet marad

    def test_cveintel_keeps_vulndb_kev(self):
        f = cvedb.match("apache", "http server", "2.4.49")[0]

        async def kev(client):
            return {}                                                # pl. a CISA-letöltés nem sikerült

        async def epss(client, ids):
            for c in ids:
                cveintel._epss[c] = (9e18, None)
        with mock.patch.object(cveintel, "_load_kev", kev), mock.patch.object(cveintel, "_load_epss", epss):
            n = asyncio.run(cveintel.enrich([f]))
        self.assertTrue(f["kev"])
        self.assertEqual(n, 1)
        self.assertIn("epss", f)


class AiGroupingTest(_Tmp):
    """Az AI Recon a vulndb-CVE-ket termék+verziónként egy leletként látja (szabály a promptban)."""

    def test_grouped_per_product_version(self):
        from app import ipgroup
        from app.airecon import agent, tools
        prods = []
        manual = cvescan.version_cves("Apache/2.4.49 (Unix)", "", prods)
        manual += cvescan.banner_cves([{"port": 22, "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"}], prods)
        cve = cvescan.combine(manual, prods)
        host = {"host": "a.example", "ips": ["192.0.2.1"], "cve": cve}
        fs = {f["id"]: f for f in tools._findings(host)}
        g = fs["vulndb:http server 2.4.49"]
        self.assertEqual((g["cve_count"], g["severity"], g["method"]), (2, "critical", "version"))
        self.assertTrue(g["kev"])
        self.assertEqual(set(g["kev_cves"]), {"CVE-2021-41773", "CVE-2021-42013"})
        s = fs["vulndb:openssh 8.9p1"]
        self.assertEqual(s["method"], "version-distro")
        self.assertTrue(s["cve"].startswith("CVE-2024-6387"))           # legnagyobb EPSS elöl
        self.assertIn("openssh-sshole", fs)                              # kézi lelet külön marad
        # a kritikus-számláló a csoportot egynek veszi, egy másik hostnév ugyanazon az IP-n sem duplázza
        twin = {**host, "host": "b.example"}
        self.assertEqual(ipgroup.critical_count([host, twin], [], tools._findings), 1)
        self.assertIn("vulndb:", agent.SYSTEM)
        self.assertIn("vulndb:", agent.SUMMARY_PROMPT)


class FallbackTest(_Tmp):
    with_db = False

    def test_no_vulndb_manual_only(self):
        self.assertFalse(cvedb.status()["available"])
        prods = []
        manual = cvescan.version_cves("Apache/2.4.49 (Unix)", "", prods)
        self.assertEqual(cvescan.combine(manual, prods), manual)
        self.assertEqual(cvedb.match("apache", "http server", "2.4.49"), [])


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _Export(_Resp):
    """Az export válasza: feljegyzi, mekkora darabokat kér az update() (streamelés ellenőrzése)."""
    reads: list = []

    def read(self, n=-1):
        _Export.reads.append(n)
        return super().read(n)


class UpdateTest(_Tmp):
    with_db = False

    def _gz(self, extra):
        src = os.path.join(self.tmp.name, "src.sqlite")
        build_db(src, extra_cves=extra)
        with open(src, "rb") as fh:
            raw = gzip.compress(fh.read())
        os.remove(src)
        return raw

    def _urlopen(self, raw, sha=None):
        def op(req, timeout=None):
            if req.full_url.endswith(".sha256"):
                return _Resp(f"{sha or hashlib.sha256(raw).hexdigest()}  vulndb.sqlite.gz\n".encode())
            return _Export(raw)
        return op

    def _no_tmp(self):
        self.assertEqual([n for n in os.listdir(self.tmp.name) if n.endswith(".tmp")], [])

    def test_update_ok_and_status(self):
        raw = self._gz(1000)
        _Export.reads = []
        # kis darabmérettel: a letöltés és a kibontás is sok darabban megy (streamelve, nem egyben a memóriában)
        with mock.patch("urllib.request.urlopen", self._urlopen(raw)), mock.patch.object(cvedb, "CHUNK", 4096):
            st = cvedb.update()
        self.assertTrue(all(0 < n <= 4096 for n in _Export.reads))          # sosem read() „mindent”
        self.assertGreater(len(_Export.reads), 3)
        self.assertTrue(st["available"])
        self.assertGreaterEqual(st["cve_count"], 1000)
        self.assertFalse(cvedb.needs_update())
        self.assertEqual([n for n in os.listdir(self.tmp.name) if n.endswith(".tmp")], [])

    def test_rejects_bad_sha_small_db_and_bomb(self):
        raw = self._gz(1000)
        with mock.patch("urllib.request.urlopen", self._urlopen(raw, sha="0" * 64)):
            with self.assertRaisesRegex(OSError, "SHA-256"):
                cvedb.update()
        with mock.patch("urllib.request.urlopen", self._urlopen(self._gz(0))):
            with self.assertRaisesRegex(OSError, "kevés"):
                cvedb.update()
        with mock.patch("urllib.request.urlopen", self._urlopen(raw)), mock.patch.object(cvedb, "MAX_UNPACKED", 1024):
            with self.assertRaisesRegex(OSError, "korlát"):
                cvedb.update()
        self.assertFalse(cvedb.available())                          # semmi nem került a helyére
        self._no_tmp()

    def test_limits_leave_no_temp_files(self):
        raw = self._gz(1000)
        with mock.patch("urllib.request.urlopen", self._urlopen(raw)), mock.patch.object(cvedb, "CHUNK", 4096), \
                mock.patch.object(cvedb, "MAX_DOWNLOAD", 10000):
            with self.assertRaisesRegex(OSError, "korlát"):
                cvedb.update()
        self._no_tmp()
        with mock.patch("urllib.request.urlopen", self._urlopen(raw)), mock.patch.object(cvedb, "CHUNK", 4096), \
                mock.patch.object(cvedb, "MAX_UNPACKED", 50000):
            with self.assertRaisesRegex(OSError, "korlát"):
                cvedb.update()
        self._no_tmp()
        cut = raw[: len(raw) // 2]                                       # csonka gzip
        with mock.patch("urllib.request.urlopen", self._urlopen(cut)):
            with self.assertRaisesRegex(OSError, "csonka"):
                cvedb.update()
        self._no_tmp()
        # meglévő jó példányt a hibás frissítés nem bántja
        with mock.patch("urllib.request.urlopen", self._urlopen(raw)):
            cvedb.update()
        before = os.stat(cvedb.export_path()).st_mtime_ns
        with mock.patch("urllib.request.urlopen", self._urlopen(raw)), mock.patch.object(cvedb, "MAX_UNPACKED", 1024):
            with self.assertRaises(OSError):
                cvedb.update()
        self.assertEqual(os.stat(cvedb.export_path()).st_mtime_ns, before)
        self._no_tmp()

    def test_auto_update_disabled_by_env(self):
        with mock.patch.dict(os.environ, {"RECON_VULNDB_AUTO": "0"}), mock.patch.object(cvedb, "update") as up:
            self.assertIsNone(cvedb.auto_update_in_background())
        up.assert_not_called()

    def test_needs_update_after_two_days(self):
        import time
        p = cvedb.export_path()
        with open(p, "wb") as f:
            f.write(b"x")
        self.assertFalse(cvedb.needs_update())
        old = time.time() - 2 * 24 * 3600 - 60
        os.utime(p, (old, old))
        self.assertTrue(cvedb.needs_update())

    def test_auto_update_loops(self):
        calls = []

        def fake_sleep(_):
            calls.append("s")
            if len(calls) >= 2:
                raise SystemExit

        with mock.patch.dict(os.environ, {"RECON_VULNDB_AUTO": "1"}), mock.patch.object(cvedb, "needs_update", return_value=True), \
                mock.patch.object(cvedb, "update") as up, mock.patch("time.sleep", fake_sleep), \
                mock.patch("threading.Thread") as th:
            cvedb.auto_update_in_background()
            run = th.call_args.kwargs["target"]
            with self.assertRaises(SystemExit):
                run()
        self.assertEqual(up.call_count, 2)


if __name__ == "__main__":
    unittest.main()
