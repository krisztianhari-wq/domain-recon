import os
import unittest
from unittest import mock

from app import subscriber


class SubscriberTest(unittest.TestCase):
    def test_drops_isp_pool_names(self):
        for h in ["05bb9bfc.dsl.pool.example.net", "0526dcdb.unconfigured.pool.example.net",
                  "20014c4e2146040036c88eb4704e039d.access.pool.example.net", "c1d2e3.fixip.pool.example.net",
                  "05bb9bfc.nat.pool.example.net", "1f2ec1c6.pool.example.net"]:
            self.assertTrue(subscriber.is_subscriber(h), h)

    def test_keeps_real_hosts(self):
        for h in ["example.net", "www.example.net", "vpn.example.net", "static-1-2-3-4.idc.example.net",
                  "pool.example.net", "api.pool-manager.example.net", "dsl.example.net", "mobile.example.net",
                  "grafana.kvr-devonprem.fms.example.net"]:
            self.assertFalse(subscriber.is_subscriber(h), h)

    def test_split_and_switch(self):
        names = ["a.example.net", "05bb9bfc.dsl.pool.example.net"]
        self.assertEqual(subscriber.split(names), (["a.example.net"], ["05bb9bfc.dsl.pool.example.net"]))
        with mock.patch.dict(os.environ, {"RECON_KEEP_SUBSCRIBER": "1"}):
            self.assertEqual(subscriber.split(names), (names, []))

    def test_extra_patterns(self):
        with mock.patch.dict(os.environ, {"RECON_SUBSCRIBER_PATTERNS": r"^cust-\d+\.example\.net$"}):
            self.assertTrue(subscriber.is_subscriber("cust-12.example.net"))
            self.assertFalse(subscriber.is_subscriber("www.example.net"))


if __name__ == "__main__":
    unittest.main()
