import io
import os
import socket
import tempfile
import unittest
from ipaddress import IPv4Network
from unittest import mock

from src.dns import is_blocked_address
from src.iran_networks import IranNetworkRegistry, verify_iranian_origin
from src.naming import GeoLocator
from src.parser import ConfigParser
from src.socks5_checker import ProxyChecker
from src.tcp_checker import TCPPreChecker
from src.xray_validator import E2ETestResult
from v2ray_checker import ConfigCheckerBot


class AddressSafetyTests(unittest.TestCase):
    def test_blocked_address_ranges(self):
        blocked = (
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "240.0.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        )
        for address in blocked:
            with self.subTest(address=address):
                self.assertTrue(is_blocked_address(address))

        allowed = (
            "8.8.8.8",
            "1.1.1.1",
            "2001:4860:4860::8888",
            "192.0.2.1",
            "203.0.113.8",
            "2001:db8::1",
        )
        for address in allowed:
            with self.subTest(address=address):
                self.assertFalse(is_blocked_address(address))
        self.assertFalse(is_blocked_address("not-an-ip"))

    def test_tcp_precheck_rejects_private_and_metadata_targets(self):
        config = ConfigParser.parse_config_line(
            "vless://uuid@proxy.example:443?security=none"
        )
        checker = TCPPreChecker(timeout=0.1)
        for target in ("127.0.0.1", "169.254.169.254"):
            with self.subTest(target=target):
                with (
                    mock.patch(
                        "src.tcp_checker.getaddrinfo_with_timeout",
                        return_value=[
                            (
                                socket.AF_INET,
                                socket.SOCK_STREAM,
                                6,
                                "",
                                (target, 443),
                            )
                        ],
                    ),
                    mock.patch("src.tcp_checker.socket.socket") as socket_cls,
                ):
                    success, message = checker.test_config_tcp(config)
                self.assertFalse(success)
                self.assertEqual(message, "Blocked target address")
                socket_cls.assert_not_called()

    def test_proxy_checker_rejects_hostnames_resolving_to_private_ranges(self):
        checker = ProxyChecker(sources={"socks5": ("socks5", "out.json")})
        with mock.patch(
            "src.socks5_checker.getaddrinfo_with_timeout",
            return_value=[
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))
            ],
        ):
            self.assertEqual(
                checker.build_candidates(
                    [{"proxy": "socks5://evil.example:1080"}]
                ),
                [],
            )
        with mock.patch(
            "src.socks5_checker.getaddrinfo_with_timeout",
            return_value=[
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0))
            ],
        ):
            self.assertEqual(
                len(
                    checker.build_candidates(
                        [{"proxy": "socks5://good.example:1080"}]
                    )
                ),
                1,
            )


class IranOriginQuorumTests(unittest.TestCase):
    class FakeResponse:
        def __init__(self, value):
            self.value = value

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, _size):
            return self.value.encode("ascii")

    class FakeOpener:
        def __init__(self, values):
            self.values = iter(values)

        def open(self, _request, timeout):
            value = next(self.values)
            if isinstance(value, Exception):
                raise value
            return IranOriginQuorumTests.FakeResponse(value)

    def setUp(self):
        self.registry = IranNetworkRegistry([IPv4Network("5.10.0.0/24")])

    def test_accepts_two_consistent_endpoints_when_one_is_unavailable(self):
        endpoints = ("https://one.invalid", "https://two.invalid", "https://three.invalid")
        with mock.patch(
            "src.iran_networks.urllib.request.build_opener",
            return_value=self.FakeOpener(
                (OSError("down"), "5.10.0.1", "5.10.0.1")
            ),
        ):
            self.assertTrue(verify_iranian_origin(self.registry, endpoints))

        with mock.patch(
            "src.iran_networks.urllib.request.build_opener",
            return_value=self.FakeOpener(
                ("5.10.0.1", OSError("down"), "5.10.0.2")
            ),
        ):
            self.assertFalse(verify_iranian_origin(self.registry, endpoints))

    def test_rejects_when_fewer_than_two_endpoints_succeed(self):
        endpoints = ("https://one.invalid", "https://two.invalid", "https://three.invalid")
        with mock.patch(
            "src.iran_networks.urllib.request.build_opener",
            return_value=self.FakeOpener(
                ("5.10.0.1", OSError("down"), OSError("down"))
            ),
        ):
            self.assertFalse(verify_iranian_origin(self.registry, endpoints))


class GeolocationTests(unittest.TestCase):
    def test_fallback_provider_is_used_when_primary_fails(self):
        locator = GeoLocator()
        with mock.patch(
            "src.naming.urllib.request.urlopen",
            side_effect=[OSError("primary down"), io.BytesIO(b"DE\n")],
        ) as urlopen:
            self.assertEqual(locator.locate("203.0.113.8"), ("DE", "🇩🇪"))
        self.assertEqual(urlopen.call_count, 2)

    def test_details_include_asn_and_organization(self):
        locator = GeoLocator()
        payload = (
            b'{"success":true,"country_code":"US",'
            b'"connection":{"asn":12345,"org":"Example Org"}}'
        )
        with mock.patch(
            "src.naming.urllib.request.urlopen", return_value=io.BytesIO(payload)
        ):
            details = locator.locate_details("8.8.8.8")
        self.assertEqual(details["country_code"], "US")
        self.assertEqual(details["asn"], "12345")
        self.assertEqual(details["organization"], "Example Org")


class CheckerSafetyTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.result_path = os.path.join(self.temp_dir.name, "result.txt")
        self.iran_path = os.path.join(self.temp_dir.name, "iran.txt")
        self.port_directory = os.path.join(self.temp_dir.name, "split-by-port")
        self.security_directory = os.path.join(self.temp_dir.name, "split-by-security")
        self.config = ConfigParser.parse_config_line(
            "vless://uuid@proxy.example:443?security=tls#old"
        )

    def make_bot(self):
        bot = ConfigCheckerBot(
            output_file=self.result_path,
            iran_file=self.iran_path,
            max_workers=1,
            xray_workers=1,
            max_configs=1,
            port_directory=self.port_directory,
            security_directory=self.security_directory,
        )
        bot.geolocator.locate = lambda _ip: ("DE", "🇩🇪")
        return bot

    def _phase0_patches(self):
        registry = IranNetworkRegistry([IPv4Network("5.10.0.0/24")])
        return (
            mock.patch(
                "v2ray_checker.IranNetworkRegistry.from_official_feed",
                return_value=registry,
            ),
            mock.patch("v2ray_checker.verify_iranian_origin", return_value=False),
        )

    def test_no_configs_preserves_existing_outputs_and_fails(self):
        with open(self.result_path, "w", encoding="utf-8") as handle:
            handle.write("previous result")
        with open(self.iran_path, "w", encoding="utf-8") as handle:
            handle.write("previous iran")
        bot = self.make_bot()
        bot.source_manager.get_configs_with_fallback = lambda: []
        p1, p2 = self._phase0_patches()
        with p1, p2:
            self.assertEqual(bot.run(), 1)
        with open(self.result_path, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "previous result")
        with open(self.iran_path, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "previous iran")

    def test_zero_xray_working_preserves_existing_outputs_and_records_failure(self):
        with open(self.result_path, "w", encoding="utf-8") as handle:
            handle.write("previous result")
        bot = self.make_bot()
        bot.source_manager.get_configs_with_fallback = lambda: [self.config]
        bot.tcp_checker.test_config_tcp = lambda _config: (True, "TCP OK")
        bot.xray_validator.test_config_e2e = lambda _config: E2ETestResult(
            False, failure_reason="egress_unreachable"
        )
        p1, p2 = self._phase0_patches()
        with (
            p1,
            p2,
            mock.patch("v2ray_checker.resolve_server_ip", return_value="203.0.113.8"),
        ):
            self.assertEqual(bot.run(), 1)
        with open(self.result_path, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "previous result")
        self.assertEqual(bot.failure_counts["xray_egress_unreachable"], 1)

    def test_output_order_is_deterministic_for_latency_ties(self):
        config_a = ConfigParser.parse_config_line(
            "vless://uuid-a@alpha.example:443?security=tls"
        )
        config_b = ConfigParser.parse_config_line(
            "vless://uuid-b@beta.example:443?security=tls"
        )
        bot = self.make_bot()
        with mock.patch("v2ray_checker.time.strftime", return_value="fixed"):
            bot.working_configs = [
                (config_b, 50.0, "203.0.113.9", "5.10.0.4"),
                (config_a, 50.0, "203.0.113.8", "5.10.0.4"),
            ]
            bot.save_results()
            with open(self.result_path, encoding="utf-8") as handle:
                first = handle.read()
            bot.working_configs = [
                (config_a, 50.0, "203.0.113.8", "5.10.0.4"),
                (config_b, 50.0, "203.0.113.9", "5.10.0.4"),
            ]
            bot.save_results()
            with open(self.result_path, encoding="utf-8") as handle:
                second = handle.read()
        self.assertEqual(first, second)
        lines = [
            line
            for line in first.splitlines()
            if line.strip() and not line.startswith("#")
        ]
        self.assertIn("203.0.113.8", lines[0])
        self.assertIn("203.0.113.9", lines[1])


if __name__ == "__main__":
    unittest.main()
