"""probe_services → vulndb összekötés és Exchange SE build → vulndb (helyi export kell, különben kihagyva)."""
import asyncio
import unittest

from app import cvedb, cvescan, probe_services as ps


def F(product, ver, cve=""):
    return ps._f("svc-x", "low", product, ver, "t", "t", "e", "e", cve=cve)


@unittest.skipUnless(cvedb.available(), "nincs helyi vulndb")
class SvcVulndbTest(unittest.TestCase):
    def test_langflow_old_version_grouped(self):
        out = ps.vulndb_findings([F("Langflow", "1.0.5")])
        self.assertEqual(len(out), 1)                       # egy összevont lelet, nem CVE-nként
        self.assertEqual(out[0]["id"], "svc-vulndb-langflow")
        self.assertIn("CVE-2026-115550", out[0]["cve"] + out[0]["evidence"] + str(cvedb.match("langflow", "langflow", "1.0.5")))
        self.assertLessEqual(len(out[0]["cve"].split(",")), 5)

    def test_patched_or_unknown_version_gives_nothing(self):
        self.assertEqual(ps.vulndb_findings([F("Langflow", "")]), [])
        self.assertEqual(ps.vulndb_findings([F("Tyk Gateway", "5.0.0")]), [])      # nincs vulndb-név
        self.assertEqual(ps.vulndb_findings([F("Langflow", "99.0.0")]), [])

    def test_manual_cve_not_repeated(self):
        allc = {h["cve"] for h in cvedb.match("langflow", "langflow", "1.0.5")}
        one = sorted(allc)[0]
        out = ps.vulndb_findings([F("Langflow", "1.0.5", cve=one)])
        self.assertNotIn(one, out[0]["cve"])

    def test_critical_without_kev_capped_to_high(self):
        out = ps.vulndb_findings([F("Langflow", "1.0.5")])
        if not any(h.get("kev") for h in cvedb.match("langflow", "langflow", "1.0.5")):
            self.assertNotEqual(out[0]["severity"], "critical")


@unittest.skipUnless(cvedb.available(), "nincs helyi vulndb")
class ExchangeSETest(unittest.TestCase):
    def _run(self, build):
        class R:
            status_code = 200
            text = f'<link href="/owa/auth/{build}/themes/resources/favicon.ico">'

        class C:
            async def get(self, url, timeout=8):
                return R() if url.endswith("/owa/auth/logon.aspx") else type("N", (), {"status_code": 404, "text": ""})()
        out, prods = [], []
        asyncio.run(cvescan._path_probes(C(), "https://h", out, False, prods))
        return out, prods

    def test_se_old_build_matches(self):
        out, prods = self._run("15.2.2562.40")
        self.assertEqual(len(prods), 1)
        res = cvescan.combine(out, prods)
        cves = {x["cve"] for x in res}
        self.assertIn("CVE-2026-70279", cves)
        f = next(x for x in res if x["cve"] == "CVE-2026-70279")
        self.assertNotEqual(f["severity"], "critical")
        self.assertIn("Get-ExchangeServer", f["evidence_en"])
        self.assertIn("exchange-owa-145693", {x["id"] for x in res})   # a 0-day jelenlét-lelet megmarad

    def test_se_fixed_and_old_lines(self):
        out, prods = self._run("15.2.2562.56")
        self.assertNotIn("CVE-2026-70279", {x["cve"] for x in cvescan.combine(out, prods)})
        out, prods = self._run("15.2.1544.4")        # 2019 – nincs verzió-alapú illesztés
        self.assertEqual(prods, [])


if __name__ == "__main__":
    unittest.main()
