import unittest

import ioc_reputation as rep


class TestIocReputation(unittest.TestCase):
    def setUp(self):
        rep.reset_runtime_state()

    def test_classify_indicator_auto(self):
        self.assertEqual(rep.classify_indicator("8.8.8.8"), ("ip", "8.8.8.8"))
        self.assertEqual(rep.classify_indicator("2001:4860:4860::8888"), ("ip", "2001:4860:4860::8888"))
        self.assertEqual(rep.classify_indicator("Evil.Example.COM."), ("domain", "evil.example.com"))
        md5 = "d41d8cd98f00b204e9800998ecf8427e"
        sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        self.assertEqual(rep.classify_indicator(md5.upper()), ("md5", md5))
        self.assertEqual(rep.classify_indicator(sha1.upper()), ("sha1", sha1))
        self.assertEqual(rep.classify_indicator(sha256.upper()), ("sha256", sha256))
        with self.assertRaises(rep.ReputationError):
            rep.classify_indicator("not an indicator!!")

    def test_ensure_public_target(self):
        for private_ip in ("10.0.0.1", "127.0.0.1", "192.168.1.5", "169.254.1.1"):
            with self.assertRaises(rep.ReputationError):
                rep.ensure_public_target("ip", private_ip)
        with self.assertRaises(rep.ReputationError):
            rep.ensure_public_target("domain", "db.internal")
        rep.ensure_public_target("ip", "8.8.8.8")
        rep.ensure_public_target("domain", "example.org")

    def test_build_requests(self):
        m, u, h, b = rep.build_request("virustotal", {}, "vtkey", "ip", "8.8.8.8")
        self.assertEqual(m, "GET")
        self.assertEqual(u, "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8")
        self.assertEqual(h["x-apikey"], "vtkey")
        self.assertIsNone(b)

        m, u, h, _ = rep.build_request("abuseipdb", {}, "abkey", "ip", "1.1.1.1")
        self.assertEqual(m, "GET")
        self.assertIn("api.abuseipdb.com/api/v2/check?", u)
        self.assertIn("ipAddress=1.1.1.1", u)
        self.assertEqual(h["Key"], "abkey")

        m, u, h, _ = rep.build_request("otx", {}, "otxkey", "domain", "example.org")
        self.assertEqual(m, "GET")
        self.assertEqual(u, "https://otx.alienvault.com/api/v1/indicators/domain/example.org/general")
        self.assertEqual(h["X-OTX-API-KEY"], "otxkey")

        m, u, h, b = rep.build_request("misp", {"origin": "https://misp.local"}, "mispkey", "ip", "10.1.2.3")
        self.assertEqual(m, "POST")
        self.assertEqual(u, "https://misp.local/attributes/restSearch")
        self.assertEqual(h["Authorization"], "mispkey")
        self.assertIn(b'"10.1.2.3"', b)

    def test_lookup_confirm_cache_and_rate_limit(self):
        calls = []

        def fake_transport(method, url, headers, body):
            calls.append((method, url))
            return 200, {
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 3, "suspicious": 1, "harmless": 50, "undetected": 20
                        },
                        "reputation": -12,
                    }
                }
            }

        cfg = rep.normalize_provider_config("virustotal", {"enabled": True, "cache_seconds": 300, "max_per_min": 1, "max_per_day": 5})

        blocked = rep.lookup_one("virustotal", cfg, "k", "ip", "8.8.8.8", public_confirm=False, transport=fake_transport)
        self.assertFalse(blocked["ok"])
        self.assertEqual(len(calls), 0)

        first = rep.lookup_one("virustotal", cfg, "k", "ip", "8.8.8.8", public_confirm=True, transport=fake_transport, now_fn=lambda: 1000.0)
        self.assertTrue(first["ok"])
        self.assertFalse(first["cached"])
        self.assertEqual(first["verdict"], "malicious")
        self.assertEqual(first["metrics"]["malicious"], 3)
        self.assertEqual(len(calls), 1)

        cached = rep.lookup_one("virustotal", cfg, "k", "ip", "8.8.8.8", public_confirm=True, transport=fake_transport, now_fn=lambda: 1010.0)
        self.assertTrue(cached["ok"])
        self.assertTrue(cached["cached"])
        self.assertEqual(len(calls), 1)

        with self.assertRaises(rep.ReputationError):
            rep.lookup_one("virustotal", cfg, "k", "ip", "1.1.1.1", public_confirm=True, transport=fake_transport, now_fn=lambda: 1020.0)

    def test_abuseipdb_otx_misp_projections_and_404(self):
        cfg_ab = rep.normalize_provider_config("abuseipdb", {"enabled": True, "cache_seconds": 0})
        res_domain = rep.lookup_one("abuseipdb", cfg_ab, "k", "domain", "example.org", public_confirm=True)
        self.assertFalse(res_domain["ok"])

        res_ab = rep.lookup_one(
            "abuseipdb", cfg_ab, "k", "ip", "8.8.8.8", public_confirm=True,
            transport=lambda *_: (200, {"data": {"abuseConfidenceScore": 85, "totalReports": 12, "countryCode": "US", "isp": "Test ISP"}}),
        )
        self.assertTrue(res_ab["ok"])
        self.assertEqual(res_ab["verdict"], "malicious")
        self.assertEqual(res_ab["metrics"]["abuse_confidence_score"], 85)

        cfg_otx = rep.normalize_provider_config("otx", {"enabled": True, "cache_seconds": 0})
        res_otx = rep.lookup_one(
            "otx", cfg_otx, "k", "domain", "example.org", public_confirm=True,
            transport=lambda *_: (200, {"pulse_info": {"count": 2}, "reputation": 0}),
        )
        self.assertTrue(res_otx["ok"])
        self.assertEqual(res_otx["verdict"], "suspicious")

        cfg_misp = rep.normalize_provider_config("misp", {"enabled": True, "origin": "https://misp.internal", "cache_seconds": 0})
        res_misp = rep.lookup_one(
            "misp", cfg_misp, "k", "ip", "10.0.0.5", public_confirm=False,
            transport=lambda *_: (200, {"response": {"Attribute": [{"value": "10.0.0.5", "event_id": "42"}]}}),
        )
        self.assertTrue(res_misp["ok"])
        self.assertEqual(res_misp["verdict"], "malicious")
        self.assertEqual(res_misp["metrics"]["exact_matches"], 1)

        cfg_vt = rep.normalize_provider_config("virustotal", {"enabled": True, "cache_seconds": 0})
        res_404 = rep.lookup_one(
            "virustotal", cfg_vt, "k", "md5", "d41d8cd98f00b204e9800998ecf8427e", public_confirm=True,
            transport=lambda *_: (404, {}),
        )
        self.assertTrue(res_404["ok"])
        self.assertEqual(res_404["verdict"], "not_found")


if __name__ == "__main__":
    unittest.main()
