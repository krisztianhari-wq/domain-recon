"""RPKI/BGP útválasztási helyzet (álkliens, dokumentációs IP-k / AS64496–64511; hálózat nélkül)."""
import asyncio
import unittest
from unittest import mock

from app import routing


class R:
    status_code = 200

    def __init__(self, data, code=200):
        self._d, self.status_code = data, code

    def json(self):
        return {"data": self._d}


class Fake:
    """ip → (prefix, asns); prefix → (rpki-status, routing-status). Ismeretlen / hibás → kivétel vagy 500."""

    def __init__(self, nets, rpki, rs=None, fail=()):
        self.nets, self.rpki, self.rs, self.fail, self.calls = nets, rpki, rs or {}, set(fail), []

    async def get(self, url, params=None):
        kind = url.rsplit("/data.json", 1)[0].rsplit("/", 1)[1]
        self.calls.append((kind, dict(params)))
        if kind in self.fail:
            raise RuntimeError("down")
        if kind == "network-info":
            n = self.nets.get(params["resource"])
            return R({"prefix": n[0], "asns": n[1]}) if n else R({}, 500)
        if kind == "rpki-validation":
            st = self.rpki.get(params["prefix"], "unknown")
            roas = [{"origin": "64496", "prefix": params["prefix"], "max_length": 24, "validity": st}] if st.startswith("invalid") else []
            return R({"status": "invalid" if st.startswith("invalid") else st, "validating_roas": roas})
        return R(self.rs.get(params["resource"], {"origins": [{"origin": 64496}], "more_specifics": []}))


def H(name, *ips):
    return {"host": name, "ips": list(ips), "alive": True}


def run(hosts, fake):
    routing._cache.clear()
    with mock.patch.object(routing, "_public", lambda ip: True):
        return asyncio.run(routing.analyze(hosts, client=fake))


class RpkiStateTest(unittest.TestCase):
    def test_states(self):
        self.assertEqual(routing.rpki_state({"status": "valid"}), ("valid", ""))
        self.assertEqual(routing.rpki_state({"status": "unknown"}), ("not-found", ""))
        self.assertEqual(routing.rpki_state({"status": "invalid", "validating_roas": [{"validity": "invalid_length"}]}), ("invalid", "length"))
        self.assertEqual(routing.rpki_state({"status": "invalid", "validating_roas": [{"validity": "invalid_asn"}]}), ("invalid", "asn"))
        # hiányzó / értelmezhetetlen válasz: unknown, nem találat
        self.assertEqual(routing.rpki_state(None), ("unknown", ""))
        self.assertEqual(routing.rpki_state({"status": "whatever"}), ("unknown", ""))


class AnalyzeTest(unittest.TestCase):
    def test_findings_and_prefix_dedup(self):
        fake = Fake({"192.0.2.10": ("192.0.2.0/24", ["64496"]), "192.0.2.11": ("192.0.2.0/24", ["64496"]),
                     "198.51.100.5": ("198.51.100.0/24", ["64497"]), "203.0.113.7": ("203.0.113.0/24", ["64498"])},
                    {"192.0.2.0/24": "valid", "198.51.100.0/24": "invalid_length", "203.0.113.0/24": "unknown"},
                    {"203.0.113.0/24": {"origins": [{"origin": 64498}, {"origin": 64499}], "more_specifics": [{"prefix": "203.0.113.128/25"}]}})
        res = run([H("a.example.com", "192.0.2.10"), H("b.example.com", "192.0.2.11"),
                   H("c.example.com", "198.51.100.5"), H("d.example.com", "203.0.113.7")], fake)
        self.assertEqual(res["prefixes_n"], 3)
        # a második IP ismert prefixbe esik: nincs új network-info kérés
        self.assertEqual(sum(1 for k, _ in fake.calls if k == "network-info"), 3)
        ids = {(f["prefix"], f["id"]): f["severity"] for f in res["findings"]}
        self.assertEqual(ids[("198.51.100.0/24", "rpki-invalid")], "high")
        self.assertEqual(ids[("203.0.113.0/24", "rpki-no-roa")], "info")
        self.assertEqual(ids[("203.0.113.0/24", "bgp-moas")], "low")
        self.assertEqual(ids[("203.0.113.0/24", "bgp-more-specific")], "info")
        self.assertFalse([k for k in ids if k[0] == "192.0.2.0/24"])
        self.assertEqual(res["counts"], {"valid": 1, "invalid": 1, "not-found": 1, "unknown": 0})
        self.assertEqual(res["findings"][0]["id"], "rpki-invalid")          # súlyosság szerint rendezve
        p = next(x for x in res["prefixes"] if x["prefix"] == "192.0.2.0/24")
        self.assertEqual(p["hosts"], ["a.example.com", "b.example.com"])

    def test_source_failure_is_unknown_not_finding(self):
        res = run([H("a.example.com", "192.0.2.10")], Fake({}, {}, fail=("network-info",)))
        self.assertEqual(res["prefixes_n"], 0)
        self.assertEqual(res["ips_unknown"], 1)
        self.assertEqual(res["findings"], [])
        # az RPKI-forrás hibája: a prefix látszik, de unknown, leletet nem ad
        res = run([H("a.example.com", "192.0.2.10")], Fake({"192.0.2.10": ("192.0.2.0/24", ["64496"])}, {}, fail=("rpki-validation", "routing-status")))
        self.assertEqual(res["prefixes"][0]["rpki"], "unknown")
        self.assertEqual(res["findings"], [])

    def test_private_ips_skipped_and_cap(self):
        routing._cache.clear()
        fake = Fake({}, {})
        res = asyncio.run(routing.analyze([H("a.example.com", "10.0.0.1", "127.0.0.1")], client=fake))
        self.assertEqual(res["ips_total"], 0)
        self.assertEqual(fake.calls, [])
        hosts = [H(f"h{i}.example.com", f"192.0.2.{i}") for i in range(1, 9)]
        res = run_cap(hosts)
        self.assertEqual((res["ips_total"], res["ips_checked"]), (8, 3))

    def test_cache_per_prefix(self):
        fake = Fake({"192.0.2.10": ("192.0.2.0/24", ["64496"])}, {"192.0.2.0/24": "valid"})
        routing._cache.clear()
        with mock.patch.object(routing, "_public", lambda ip: True):
            asyncio.run(routing.analyze([H("a.example.com", "192.0.2.10")], client=fake))
            n = len(fake.calls)
            asyncio.run(routing.analyze([H("a.example.com", "192.0.2.10")], client=fake))
        self.assertEqual(len(fake.calls), n)


def run_cap(hosts):
    routing._cache.clear()
    with mock.patch.object(routing, "_public", lambda ip: True):
        return asyncio.run(routing.analyze(hosts, client=Fake({}, {}), max_ips=3))


class ReportTest(unittest.TestCase):
    def test_report_lines(self):
        from app import report
        fake = Fake({"198.51.100.5": ("198.51.100.0/24", ["64497"])}, {"198.51.100.0/24": "invalid_asn"})
        res = run([H("c.example.com", "198.51.100.5")], fake)
        scan = {"ext": {"routing": {"status": "done", "result": res}}}
        for lang in ("hu", "en"):
            txt = "\n".join(report._ext_lines(scan, lang))
            self.assertIn("198.51.100.0/24", txt)
            self.assertIn("invalid 1", txt)

    def test_ext_kind_registered(self):
        from app import engine
        self.assertIn("routing", engine.Engine.EXT_KINDS)


if __name__ == "__main__":
    unittest.main()
