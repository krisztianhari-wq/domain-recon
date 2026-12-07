"""2026-12-07 KEV-kör: Drupal, REDCap, Exchange, GeoServer, jelenlét-csomag (szintetikus bemenetek, nincs hálózat)."""
import asyncio
import unittest

from app import cvescan as c, cvedb, fingerprint


class H(dict):
    def get(self, k, d=""):
        return {kk.lower(): vv for kk, vv in self.items()}.get(k.lower(), d)


class R:
    def __init__(self, code, text):
        self.status_code, self.text = code, text


class Cl:
    def __init__(self, routes):
        self.routes = routes

    async def get(self, url, timeout=8):
        for suffix, r in self.routes.items():
            if url.endswith(suffix):
                return r
        return R(404, "")


def ids(o):
    return {x["id"] for x in o}


def probe(routes, drupal=False):
    out = []
    asyncio.run(c._path_probes(Cl(routes), "https://h", out, drupal))
    return out


class DrupalTest(unittest.TestCase):
    def test_major_only_is_presence(self):
        o = []
        self.assertTrue(c._drupal('<meta name="Generator" content="Drupal 11 (https://www.drupal.org)"/>', o))
        self.assertEqual(ids(o), {"drupal-installer-132165"})
        self.assertIn("11.3.23", o[0]["evidence_en"])

    def test_asset_v_is_not_core_version(self):
        o = []
        c._drupal('<script src="/core/assets/vendor/jquery/jquery.min.js?v=4.0.0"></script>', o)
        self.assertEqual(ids(o), {"drupal-installer-132165"})
        self.assertNotIn("4.0.0", o[0]["evidence"])

    def test_full_version_leaves_it_to_vulndb(self):
        o = []
        self.assertFalse(c._drupal('<meta name="Generator" content="Drupal 10.2.3 (https://www.drupal.org)"/>', o))
        self.assertEqual(o, [])
        d = {x["name"]: x for x in fingerprint.tech_detect({}, [], '<meta name="Generator" content="Drupal 10.2.3 (https://www.drupal.org)"/>')}
        self.assertEqual((d["Drupal"]["vendor"], d["Drupal"]["product"], d["Drupal"]["version"]), ("drupal", "drupal", "10.2.3"))

    def test_not_drupal(self):
        o = []
        self.assertFalse(c._drupal("<html><p>drupal is mentioned</p></html>", o))
        self.assertEqual(o, [])

    def test_installer_exposed_only_when_installer_step(self):
        step = "<title>Choose language | Drupal</title>"
        self.assertEqual(ids(probe({"/core/install.php": R(200, step)}, True)), {"drupal-installer-exposed"})
        self.assertEqual(probe({"/core/install.php": R(200, "<title>Drupal already installed | Drupal</title>")}, True), [])
        self.assertEqual(probe({"/core/install.php": R(200, step)}, False), [])   # nem Drupal → nem kérjük


class RedcapTest(unittest.TestCase):
    def _r(self, v):
        o, p = [], []
        c._redcap(f'<link href="/redcap/redcap_v{v}/Resources/images/favicon.ico">', o, p)
        return o, p

    def test_ranges(self):
        for v in ("13.3.0", "16.0.49", "16.1.0", "17.3.10", "17.4.4"):
            self.assertEqual(ids(self._r(v)[0]), {"redcap-code-injection"}, v)
        for v in ("13.2.9", "16.0.50", "17.4.5"):
            self.assertEqual(self._r(v)[0], [], v)

    def test_product_for_vulndb(self):
        self.assertEqual([(x.vendor, x.product, x.version) for x in self._r("16.0.53")[1]], [("vanderbilt", "redcap", "16.0.53")])


class PresenceTest(unittest.TestCase):
    def _w(self, body="", headers=None):
        o, p = [], []
        c._webapps(body, H(headers or {}), o, p)
        return o, p

    def test_exchange(self):
        o = probe({"/owa/auth/logon.aspx": R(200, '<link href="/owa/auth/15.2.1544.4/themes/resources/favicon.ico">')})
        self.assertEqual(ids(o), {"exchange-owa-145693"})
        self.assertIn("15.2.1544.4", o[0]["evidence_en"])
        self.assertEqual(probe({"/owa/auth/logon.aspx": R(404, "/owa/auth/")}), [])

    def test_geoserver_vcenter_axis_sap(self):
        self.assertEqual(ids(probe({"/geoserver/web/": R(200, "<title>GeoServer: Welcome</title>")})), {"geoserver-120705"})
        self.assertEqual(ids(probe({"/ui/": R(200, "<title>ID_VC_Welcome</title>")})), {"vcenter-123890"})
        self.assertEqual(ids(probe({"/axis/": R(200, "<h1>Hello! Welcome to Apache-Axis.</h1>")})), {"axis-90436"})
        self.assertEqual(ids(probe({"/irj/portal": R(200, "<title>SAP NetWeaver Portal</title>")})), {"sap-ep-42884"})
        self.assertEqual(probe({"/ui/": R(200, "<title>Welcome</title>"), "/axis/": R(200, "hello")}), [])

    def test_expressway_micollab_roller_xo_monai(self):
        self.assertEqual(ids(self._w("<title>Cisco Expressway-E</title>")[0]), {"expressway-76466"})
        o = self._w("<title>Mitel MiCollab</title>")[0]
        self.assertEqual(ids(o), {"micollab-awv"})
        self.assertEqual(len(c._ids(o[0])), 5)
        self.assertEqual(ids(self._w('<p>Powered by <a href="x">Apache Roller</a></p>')[0]), {"roller-129448"})
        self.assertEqual(ids(self._w("<title>Xen Orchestra</title>")[0]), {"xo-133469"})
        self.assertEqual(ids(self._w("<title>MONAILabel - Swagger UI</title>")[0]), {"monai-133968"})
        self.assertEqual(self._w("<title>Welcome</title> cisco expressway micollab roller"), ([], []))

    def test_hfs(self):
        o, p = self._w(headers={"Server": "HFS 3.1.0"})
        self.assertEqual(ids(o), {"hfs-61500"})
        self.assertEqual(p[0].version, "3.1.0")
        self.assertEqual(self._w(headers={"Server": "HFS 3.2.2"})[0], [])
        self.assertEqual(ids(self._w("<title>HFS</title><script src='/~/frontend/x.js'>")[0]), {"hfs-61500"})
        self.assertEqual(self._w("<title>HFS</title>")[0], [])

    def test_presence_ids_registered(self):
        for i in ("drupal-installer-132165", "exchange-owa-145693", "vcenter-123890", "geoserver-120705", "expressway-76466",
                  "micollab-awv", "roller-129448", "hfs-61500", "xo-133469", "monai-133968", "axis-90436", "sap-ep-42884"):
            self.assertIn(i, c.PRESENCE_IDS)


@unittest.skipUnless(cvedb.available(), "nincs helyi vulndb")
class VulndbMatchTest(unittest.TestCase):
    def _m(self, v, p, ver):
        return {f["cve"] for f in cvedb.match(v, p, ver, "", "fingerprint", "teszt")}

    def test_drupal_geoserver_redcap(self):
        self.assertTrue({"CVE-2026-132165", "CVE-2026-136716"} <= self._m("drupal", "drupal", "10.2.3"))
        self.assertFalse({"CVE-2026-132165", "CVE-2026-136716"} & self._m("drupal", "drupal", "11.4.14"))
        self.assertTrue({"CVE-2026-120705", "CVE-2026-129243"} <= self._m("osgeo", "geoserver", "2.27.0"))
        self.assertIn("CVE-2026-90817", self._m("vanderbilt", "redcap", "16.0.40"))
        self.assertNotIn("CVE-2026-90817", self._m("vanderbilt", "redcap", "16.0.53"))


if __name__ == "__main__":
    unittest.main()
