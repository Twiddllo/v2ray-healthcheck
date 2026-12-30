import base64
import io
import json
import unittest
from unittest import mock

from src.iran_networks import (
    IranNetworkRegistry,
    parse_delegated_feed,
    verify_iranian_origin,
)
from src.naming import (
    GeoLocator,
    country_flag,
    format_config_name,
    resolve_server_ip,
    rewrite_config_name,
)
from src.parser import ConfigParser
from src.xray_validator import E2ETestResult, XrayConfigBuilder, XrayValidator


class IranNetworkTests(unittest.TestCase):
    def setUp(self):
        self.registry = IranNetworkRegistry(
            parse_delegated_feed(
                "\n".join(
                    (
                        "ripencc|IR|ipv4|5.10.0.0|4|20260101|allocated",
                        "ripencc|IR|ipv6|2001:db8:1234::|48|20260101|assigned",
                        "ripencc|US|ipv4|5.10.0.4|4|20260101|allocated",
                        "ripencc|IR|ipv4|5.10.0.8|4|20260101|available",
                    )
                )
            )
        )

    def test_registry_matches_iranian_ipv4_and_ipv6_only(self):
        self.assertTrue(self.registry.contains("5.10.0.2"))
        self.assertTrue(self.registry.contains("2001:db8:1234::1"))
        self.assertFalse(self.registry.contains("5.10.0.6"))
        self.assertFalse(self.registry.contains("2001:db8:9999::1"))
        self.assertFalse(self.registry.contains("not-an-ip"))

    def test_feed_ignores_invalid_and_unallocated_records(self):
        networks = parse_delegated_feed(
            "ripencc|IR|ipv4|invalid|5|20260101|allocated\n"
            "ripencc|IR|ipv4|5.10.0.0|0|20260101|allocated"
        )
        self.assertEqual(networks, [])

    def test_direct_origin_requires_consistent_iranian_ip_from_all_endpoints(self):
        class FakeResponse:
            def __init__(self, value):
                self.value = value

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def read(self, _size):
                return self.value.encode("ascii")

        class FakeOpener:
            def __init__(self, addresses):
                self.addresses = iter(addresses)

            def open(self, _request, timeout):
                self.assert_timeout = timeout
                return FakeResponse(next(self.addresses))

        endpoints = ("https://one.invalid", "https://two.invalid")
        with mock.patch(
            "src.iran_networks.urllib.request.build_opener",
            return_value=FakeOpener(("5.10.0.1", "5.10.0.1")),
        ):
            self.assertTrue(verify_iranian_origin(self.registry, endpoints))
        with mock.patch(
            "src.iran_networks.urllib.request.build_opener",
            return_value=FakeOpener(("5.10.0.1", "5.10.0.5")),
        ):
            self.assertFalse(verify_iranian_origin(self.registry, endpoints))


class NamingTests(unittest.TestCase):
    def test_country_flag_and_required_name_format(self):
        self.assertEqual(country_flag("DE"), "🇩🇪")
        self.assertEqual(country_flag("invalid"), "🏳️")
        self.assertEqual(
            format_config_name("DE", "203.0.113.7", 44.6),
            "🇩🇪 DE | 203.0.113.7 | 45ms",
        )

    def test_literal_and_resolved_server_ip(self):
        self.assertEqual(resolve_server_ip("2001:db8::1"), "2001:db8::1")
        with mock.patch(
            "src.naming.getaddrinfo_with_timeout",
            return_value=[
                (2, 1, 6, "", ("203.0.113.9", 0)),
            ],
        ):
            self.assertEqual(resolve_server_ip("proxy.example"), "203.0.113.9")
        with mock.patch("src.naming.getaddrinfo_with_timeout", return_value=[]):
            self.assertIsNone(resolve_server_ip("unresolvable.invalid"))

    def test_geolocation_failure_uses_unknown_country(self):
        locator = GeoLocator()
        with mock.patch(
            "src.naming.urllib.request.urlopen", side_effect=OSError("offline")
        ):
            self.assertEqual(locator.locate("203.0.113.8"), ("ZZ", "🏳️"))

    def test_geolocation_success_is_cached_by_resolved_ip(self):
        locator = GeoLocator()
        response = io.BytesIO(b'{"success":true,"country_code":"DE"}')
        with mock.patch(
            "src.naming.urllib.request.urlopen", return_value=response
        ) as urlopen:
            self.assertEqual(locator.locate("203.0.113.8"), ("DE", "🇩🇪"))
            self.assertEqual(locator.locate("203.0.113.8"), ("DE", "🇩🇪"))
        urlopen.assert_called_once()

    def test_rewrites_vless_link_name(self):
        raw = "vless://uuid@proxy.example:443?security=tls#old-name"
        named = rewrite_config_name(raw, "vless", "🇩🇪 DE | 203.0.113.8 | 45ms")
        self.assertIn("#🇩🇪 DE | 203.0.113.8 | 45ms", named)
        parsed = ConfigParser.parse_config_line(named)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.name, "🇩🇪 DE | 203.0.113.8 | 45ms")

    def test_rewrites_vmess_name_without_losing_configuration(self):
        data = {"add": "proxy.example", "port": "443", "id": "uuid", "ps": "old"}
        encoded = base64.b64encode(json.dumps(data).encode()).decode()
        named = rewrite_config_name(
            f"vmess://{encoded}", "vmess", "🇩🇪 DE | 203.0.113.8 | 45ms"
        )
        parsed = ConfigParser.parse_config_line(named)
        self.assertEqual(parsed.name, "🇩🇪 DE | 203.0.113.8 | 45ms")
        self.assertEqual(parsed.server, "proxy.example")
        self.assertEqual(parsed.port, 443)


class E2ETests(unittest.TestCase):
    def make_validator(self):
        validator = XrayValidator()
        validator._site_is_reachable_through_proxy = (
            lambda _port, _endpoint: True
        )
        return validator

    def test_egress_requires_three_successful_consistent_endpoint_results(self):
        validator = self.make_validator()
        observations = iter(
            (("5.10.0.2", 30.0), ("5.10.0.2", 45.0), ("5.10.0.2", 60.0))
        )
        validator._fetch_ip_through_proxy = lambda _port, _endpoint: next(observations)
        result = validator._verify_proxy_egress(10809)
        self.assertEqual(result, E2ETestResult(True, 45.0, "5.10.0.2"))

    def test_egress_fails_on_endpoint_failure_or_ip_mismatch(self):
        validator = self.make_validator()
        observations = iter(
            (("5.10.0.2", 30.0), ("5.10.0.2", 45.0), ("5.10.0.3", 60.0))
        )
        validator._fetch_ip_through_proxy = lambda _port, _endpoint: next(observations)
        self.assertFalse(validator._verify_proxy_egress(10809).success)

        def fail(_port, _endpoint):
            raise TimeoutError

        validator._fetch_ip_through_proxy = fail
        self.assertFalse(validator._verify_proxy_egress(10809).success)

    def test_egress_retries_transient_endpoint_failure(self):
        validator = self.make_validator()
        calls = {}

        def fetch(_port, endpoint):
            calls[endpoint] = calls.get(endpoint, 0) + 1
            if endpoint == validator.IP_ENDPOINTS[0] and calls[endpoint] == 1:
                raise TimeoutError
            return "5.10.0.2", 25.0

        validator._fetch_ip_through_proxy = fetch
        result = validator._verify_proxy_egress(10809)
        self.assertTrue(result.success)
        self.assertEqual(calls[validator.IP_ENDPOINTS[0]], 2)

    def test_site_endpoints_cover_all_requested_websites(self):
        self.assertEqual(
            XrayValidator.SITE_ENDPOINTS,
            (
                "https://www.instagram.com/",
                "https://telegram.org/",
                "https://www.youtube.com/generate_204",
                "https://github.com/",
                "https://www.cloudflare.com/cdn-cgi/trace",
                "https://www.google.com/generate_204",
            ),
        )

    def test_site_access_requires_all_six_websites(self):
        validator = XrayValidator()
        checked = []

        def check(_port, endpoint):
            checked.append(endpoint)
            return True

        validator._site_is_reachable_through_proxy = check

        self.assertTrue(validator._verify_site_access(10809))
        self.assertEqual(
            checked,
            [validator.REQUIRED_SITE_ENDPOINT, *validator.SITE_ENDPOINTS],
        )

    def test_site_access_rejects_when_any_requested_website_fails(self):
        for failed_endpoint in XrayValidator.SITE_ENDPOINTS:
            with self.subTest(endpoint=failed_endpoint):
                validator = XrayValidator()

                def check(
                    _port,
                    endpoint,
                    failed=failed_endpoint,
                    required=validator.REQUIRED_SITE_ENDPOINT,
                ):
                    if endpoint == required:
                        return True
                    return endpoint != failed

                validator._site_is_reachable_through_proxy = check

                self.assertFalse(validator._verify_site_access(10809))

    def test_site_access_rejects_config_when_mci_is_unreachable(self):
        validator = XrayValidator()
        checked = []

        def check(_port, endpoint):
            checked.append(endpoint)
            return endpoint != validator.REQUIRED_SITE_ENDPOINT

        validator._site_is_reachable_through_proxy = check

        self.assertFalse(validator._verify_site_access(10809))
        self.assertEqual(checked, [validator.REQUIRED_SITE_ENDPOINT])

    def test_site_probe_accepts_success_status_and_rejects_http_error(self):
        validator = XrayValidator()
        response = mock.MagicMock()
        response.getcode.return_value = 204
        opener = mock.MagicMock()
        opener.open.return_value.__enter__.return_value = response
        with mock.patch(
            "src.xray_validator.urllib.request.build_opener",
            return_value=opener,
        ):
            self.assertTrue(
                validator._site_is_reachable_through_proxy(
                    10809, validator.SITE_ENDPOINTS[0]
                )
            )

        opener.open.side_effect = OSError("blocked")
        with mock.patch(
            "src.xray_validator.urllib.request.build_opener",
            return_value=opener,
        ):
            self.assertFalse(
                validator._site_is_reachable_through_proxy(
                    10809, validator.SITE_ENDPOINTS[0]
                )
            )

    def test_core_config_has_http_and_socks_inbounds_and_pinned_server_ip(self):
        config = ConfigParser.parse_config_line(
            "vless://uuid@proxy.example:443?security=tls&sni=proxy.example"
        )
        config.resolved_ip = "203.0.113.10"
        built = XrayConfigBuilder.build_config(config, 10808, 10809)
        self.assertEqual([item["protocol"] for item in built["inbounds"]], ["socks", "http"])
        self.assertEqual(
            built["outbounds"][0]["settings"]["vnext"][0]["address"],
            "203.0.113.10",
        )
        self.assertEqual(
            built["outbounds"][0]["streamSettings"]["tlsSettings"]["serverName"],
            "proxy.example",
        )
        self.assertNotIn(
            "allowInsecure",
            built["outbounds"][0]["streamSettings"]["tlsSettings"],
        )


if __name__ == "__main__":
    unittest.main()
