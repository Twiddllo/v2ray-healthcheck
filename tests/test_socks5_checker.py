import json
import os
import ssl
import tempfile
import unittest
from unittest import mock

from src.socks5_checker import (
    ProxyChecker,
    https_proxy_get,
    is_blocked_host,
    is_valid_ip,
    parse_proxy,
)


class FakeResponse:
    def __init__(self, status_code=200, text="", json_data=None):
        self.status_code = status_code
        self.text = text
        self._json = json_data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise OSError(f"status {self.status_code}")

    def json(self):
        return self._json


class ScriptedSession:
    """Session whose responses depend on URL and whether a proxy is used."""

    def __init__(self, handler):
        self.handler = handler

    def get(self, url, **kwargs):
        return self.handler(url, kwargs)


class ParseTests(unittest.TestCase):
    def test_parses_socks5_http_https_urls(self):
        self.assertEqual(parse_proxy("socks5://1.2.3.4:1080"), ("1.2.3.4", 1080))
        self.assertEqual(parse_proxy("socks5h://host.example:9050"), ("host.example", 9050))
        self.assertEqual(parse_proxy("http://5.6.7.8:3128"), ("5.6.7.8", 3128))
        self.assertEqual(parse_proxy("https://9.9.9.9:443"), ("9.9.9.9", 443))
        self.assertEqual(parse_proxy("socks5://[2001:db8::1]:1080"), ("2001:db8::1", 1080))

    def test_rejects_malformed_urls(self):
        for value in ("", "not-a-url", "ftp://1.2.3.4:21", "http://1.2.3.4", "https://1.2.3.4:0"):
            with self.subTest(value=value):
                self.assertIsNone(parse_proxy(value))

    def test_blocked_hosts(self):
        for host in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.1.1", "::1", "0.0.0.0"):
            with self.subTest(host=host):
                self.assertTrue(is_blocked_host(host))

    def test_public_hosts_allowed(self):
        for host in ("8.8.8.8", "1.1.1.1", "proxy.example.com", "2001:4860:4860::8888"):
            with self.subTest(host=host):
                self.assertFalse(is_blocked_host(host))

    def test_valid_ip(self):
        self.assertTrue(is_valid_ip("8.8.8.8"))
        self.assertTrue(is_valid_ip("2001:4860:4860::8888"))
        self.assertFalse(is_valid_ip("not-an-ip"))
        self.assertFalse(is_valid_ip(""))


class CandidateTests(unittest.TestCase):
    def test_dedupes_and_filters(self):
        checker = ProxyChecker()
        items = [
            {"proxy": "socks5://8.8.8.8:1080", "id": 1},
            {"proxy": "socks5://8.8.8.8:1080", "id": 2},
            {"proxy": "socks5://10.0.0.1:1080", "id": 3},
            {"proxy": "socks5://127.0.0.1:1080", "id": 4},
            {"proxy": "socks5://1.1.1.1:1080", "id": 5},
            {"proxy": "garbage", "id": 6},
        ]
        candidates = checker.build_candidates(items)
        self.assertEqual([c[1] for c in candidates], ["8.8.8.8", "1.1.1.1"])


class CountrySelectionTests(unittest.TestCase):
    def test_keeps_fewest_fastest_per_country_and_sorts(self):
        results = [
            {"country": "US", "latency_ms": 50, "id": "us1"},
            {"country": "US", "latency_ms": 10, "id": "us2"},
            {"country": "US", "latency_ms": 30, "id": "us3"},
            {"country": "US", "latency_ms": 5, "id": "us4"},
            {"country": "DE", "latency_ms": 20, "id": "de1"},
            {"country": "de", "latency_ms": 40, "id": "de2"},
            {"id": "unknown", "latency_ms": 15},
        ]
        selected, countries = ProxyChecker.select_for_countries(results, 2)
        ids = [entry["id"] for entry in selected]
        self.assertEqual(countries, 3)
        self.assertEqual(ids, ["us4", "us2", "unknown", "de1", "de2"])
        self.assertEqual(
            [entry["latency_ms"] for entry in selected],
            sorted(entry["latency_ms"] for entry in selected),
        )


class CheckOneTests(unittest.TestCase):
    def _checker(self, session=None, https_getter=None, retries=1):
        checker = ProxyChecker(
            sources={"socks5": ("socks5", "socks5.json")},
            session=session,
            https_getter=https_getter,
            retries=retries,
        )
        checker.runner_ip = "9.9.9.9"
        return checker

    def test_socks5_uses_remote_dns_and_verifies_tls(self):
        seen = []

        def handler(url, kwargs):
            seen.append(kwargs)
            if "ipify" in url:
                return FakeResponse(200, text="5.6.7.8")
            return FakeResponse(204)

        item = {"proxy": "socks5://8.8.8.8:1080", "country": "US"}
        checker = self._checker(ScriptedSession(handler))
        result = checker.check_one(item, "8.8.8.8", 1080, "socks5")
        self.assertIsNotNone(result)
        self.assertEqual(result["country"], "US")
        self.assertIn("latency_ms", result)
        self.assertTrue(result["checked_at"].endswith("Z"))
        self.assertTrue(all(kw["proxies"]["https"] == "socks5h://8.8.8.8:1080" for kw in seen))
        self.assertTrue(all(kw["verify"] is True for kw in seen))

    def test_http_uses_http_proxy_scheme(self):
        seen = []

        def handler(url, kwargs):
            seen.append(kwargs.get("proxies", {}).get("https"))
            if "ipify" in url:
                return FakeResponse(200, text="5.6.7.8")
            return FakeResponse(204)

        checker = self._checker(ScriptedSession(handler))
        result = checker.check_one({}, "1.1.1.1", 3128, "http")
        self.assertIsNotNone(result)
        self.assertEqual(seen, ["http://1.1.1.1:3128", "http://1.1.1.1:3128"])

    def test_https_uses_tls_proxy_transport(self):
        calls = []

        def fake_https(host, port, url, timeout):
            calls.append((host, port, url, timeout))
            if "ipify" in url:
                return 200, "5.6.7.8"
            return 204, ""

        checker = self._checker(https_getter=fake_https)
        result = checker.check_one({}, "4.4.4.4", 443, "https")
        self.assertIsNotNone(result)
        self.assertEqual(calls[0][:2], ("4.4.4.4", 443))
        self.assertEqual(len(calls), 2)

    def test_rejects_when_exit_ip_matches_runner(self):
        def handler(url, kwargs):
            if "ipify" in url:
                return FakeResponse(200, text="9.9.9.9")
            return FakeResponse(204)

        checker = self._checker(ScriptedSession(handler))
        self.assertIsNone(checker.check_one({}, "8.8.8.8", 1080, "socks5"))

    def test_rejects_when_connectivity_not_204(self):
        def handler(url, kwargs):
            if "ipify" in url:
                return FakeResponse(200, text="5.6.7.8")
            return FakeResponse(200)

        checker = self._checker(ScriptedSession(handler))
        self.assertIsNone(checker.check_one({}, "8.8.8.8", 1080, "socks5"))

    def test_rejects_when_ipify_not_valid_ip(self):
        def handler(url, kwargs):
            return FakeResponse(200, text="<html>blocked</html>")

        checker = self._checker(ScriptedSession(handler))
        self.assertIsNone(checker.check_one({}, "8.8.8.8", 1080, "socks5"))

    def test_retries_once_then_succeeds(self):
        calls = {"n": 0}

        def handler(url, kwargs):
            if "ipify" in url:
                calls["n"] += 1
                if calls["n"] == 1:
                    raise OSError("boom")
                return FakeResponse(200, text="5.6.7.8")
            return FakeResponse(204)

        checker = self._checker(ScriptedSession(handler))
        result = checker.check_one({}, "8.8.8.8", 1080, "socks5")
        self.assertIsNotNone(result)
        self.assertEqual(calls["n"], 2)


class HttpsTransportTests(unittest.TestCase):
    def test_relaxes_proxy_tls_but_keeps_target_verification(self):
        fake_response = mock.Mock(status=200, data=b"5.6.7.8")
        fake_manager = mock.Mock()
        fake_manager.request.return_value = fake_response

        with mock.patch("urllib3.ProxyManager", return_value=fake_manager) as manager_cls:
            status, text = https_proxy_get("4.4.4.4", 443, "https://api.ipify.org", 10.0)

        self.assertEqual((status, text), (200, "5.6.7.8"))
        kwargs = manager_cls.call_args.kwargs
        self.assertEqual(manager_cls.call_args.args[0], "https://4.4.4.4:443")
        self.assertEqual(kwargs["cert_reqs"], "CERT_REQUIRED")
        self.assertEqual(kwargs["proxy_ssl_context"].verify_mode, ssl.CERT_NONE)
        self.assertFalse(kwargs["proxy_ssl_context"].check_hostname)
        fake_manager.clear.assert_called_once()


class RunTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.outputs = {
            "socks5": os.path.join(self.temp_dir.name, "socks5.json"),
            "http": os.path.join(self.temp_dir.name, "http.json"),
            "https": os.path.join(self.temp_dir.name, "https.json"),
        }
        self.sources = {
            "socks5": ("https://input/socks5", self.outputs["socks5"]),
            "http": ("https://input/http", self.outputs["http"]),
            "https": ("https://input/https", self.outputs["https"]),
        }

    def _checker(self, session, https_getter=None, max_per_country=3):
        return ProxyChecker(
            sources=self.sources,
            session=session,
            https_getter=https_getter,
            max_per_country=max_per_country,
        )

    def test_success_writes_all_protocols(self):
        def handler(url, kwargs):
            if url == "https://input/socks5":
                return FakeResponse(200, json_data=[{"proxy": "socks5://8.8.8.8:1080", "country": "US"}])
            if url == "https://input/http":
                return FakeResponse(200, json_data=[{"proxy": "http://1.1.1.1:3128", "country": "GB"}])
            if url == "https://input/https":
                return FakeResponse(200, json_data=[{"proxy": "https://4.4.4.4:443", "country": "DE"}])
            if "raw" in url or "input/" in url:
                raise AssertionError("unexpected input url")
            proxies = kwargs.get("proxies")
            if not proxies:
                return FakeResponse(200, text="9.9.9.9")
            if "8.8.8.8" in proxies["https"] or "1.1.1.1" in proxies["https"]:
                if "ipify" in url:
                    return FakeResponse(200, text="5.6.7.8")
                return FakeResponse(204)
            raise OSError("dead")

        def fake_https(host, port, url, timeout):
            if "ipify" in url:
                return 200, "5.6.7.8"
            return 204, ""

        checker = self._checker(ScriptedSession(handler), https_getter=fake_https)
        self.assertEqual(checker.run(), 0)
        self.assertEqual(checker.tested, 3)
        self.assertEqual(checker.passed, 3)
        for kind, path in self.outputs.items():
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
            self.assertEqual(len(data), 1, kind)
            self.assertIn("latency_ms", data[0])
            self.assertIn("checked_at", data[0])

    def test_failed_source_keeps_previous_output_and_fails(self):
        with open(self.outputs["http"], "w", encoding="utf-8") as handle:
            handle.write("previous")
        with open(self.outputs["https"], "w", encoding="utf-8") as handle:
            handle.write("previous")

        def handler(url, kwargs):
            if url == "https://input/socks5":
                return FakeResponse(200, json_data=[{"proxy": "socks5://8.8.8.8:1080"}])
            if url in ("https://input/http",):
                raise OSError("network down")
            if url == "https://input/https":
                return FakeResponse(200, json_data=[{"proxy": "https://4.4.4.4:443"}])
            if not kwargs.get("proxies"):
                return FakeResponse(200, text="9.9.9.9")
            if "8.8.8.8" in kwargs["proxies"]["https"]:
                if "ipify" in url:
                    return FakeResponse(200, text="5.6.7.8")
                return FakeResponse(204)
            raise OSError("dead")

        def fake_https(host, port, url, timeout):
            return (200, "5.6.7.8") if "ipify" in url else (204, "")

        checker = self._checker(ScriptedSession(handler), https_getter=fake_https)
        self.assertEqual(checker.run(), 1)
        with open(self.outputs["http"], encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "previous")
        with open(self.outputs["socks5"], encoding="utf-8") as handle:
            self.assertEqual(len(json.load(handle)), 1)

    def test_zero_passed_keeps_previous_and_fails(self):
        with open(self.outputs["socks5"], "w", encoding="utf-8") as handle:
            handle.write("previous")
        with open(self.outputs["http"], "w", encoding="utf-8") as handle:
            handle.write("previous")
        with open(self.outputs["https"], "w", encoding="utf-8") as handle:
            handle.write("previous")

        def handler(url, kwargs):
            if url == "https://input/socks5":
                return FakeResponse(200, json_data=[{"proxy": "socks5://8.8.8.8:1080"}])
            if url == "https://input/http":
                return FakeResponse(200, json_data=[])
            if url == "https://input/https":
                return FakeResponse(200, json_data=[])
            if not kwargs.get("proxies"):
                return FakeResponse(200, text="9.9.9.9")
            raise OSError("dead")

        checker = self._checker(ScriptedSession(handler))
        self.assertEqual(checker.run(), 1)
        for path in self.outputs.values():
            with open(path, encoding="utf-8") as handle:
                self.assertEqual(handle.read(), "previous")


if __name__ == "__main__":
    unittest.main()
