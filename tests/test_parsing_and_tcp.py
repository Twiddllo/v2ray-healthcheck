import threading
import time
import socket
import unittest
from unittest import mock

from src.config_sources import ConfigSourceManager
from src.dns import getaddrinfo_with_timeout
from src.parser import ConfigParser
from src.tcp_checker import TCPPreChecker


class ParsingTests(unittest.TestCase):
    def test_malformed_and_unsupported_links_are_rejected(self):
        for line in (
            "vless://",
            "vmess://not-base64",
            "ss://invalid",
            "trojan://",
            "http://example.invalid",
        ):
            with self.subTest(line=line):
                self.assertIsNone(ConfigParser.parse_config_line(line))

    def test_subscription_deduplication_drops_duplicates_and_malformed_lines(self):
        valid = "vless://uuid@proxy.example:443?security=tls#first"
        manager = ConfigSourceManager()
        configs = manager.deduplicate(
            [valid, valid, "not a proxy", "vless://invalid"]
        )
        self.assertEqual(len(configs), 1)
        self.assertEqual(configs[0].server, "proxy.example")

    def test_deduplication_keeps_distinct_reality_keys(self):
        manager = ConfigSourceManager()
        configs = manager.deduplicate(
            [
                "vless://uuid@proxy.example:443?security=reality&pbk=key-one&sid=a",
                "vless://uuid@proxy.example:443?security=reality&pbk=key-two&sid=a",
            ]
        )
        self.assertEqual(len(configs), 2)


class TCPPrecheckTests(unittest.TestCase):
    def setUp(self):
        self.config = ConfigParser.parse_config_line(
            "vless://uuid@proxy.example:443?security=none"
        )

    def test_dns_failure_is_reported_as_failed_precheck(self):
        checker = TCPPreChecker(timeout=0.1)
        with mock.patch(
            "src.tcp_checker.getaddrinfo_with_timeout",
            return_value=[],
        ):
            success, message = checker.test_config_tcp(self.config)
        self.assertFalse(success)
        self.assertEqual(message, "DNS resolution failed")

    def test_tcp_timeout_is_not_marked_as_reachable(self):
        checker = TCPPreChecker(timeout=0.1)
        fake_socket = mock.Mock()
        fake_socket.connect.side_effect = socket.timeout()
        with (
            mock.patch(
                "src.tcp_checker.getaddrinfo_with_timeout",
                return_value=[
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.8", 443))
                ],
            ),
            mock.patch("src.tcp_checker.socket.socket", return_value=fake_socket),
        ):
            success, message = checker.test_config_tcp(self.config)
        self.assertFalse(success)
        self.assertEqual(message, "TCP timeout")

    def test_dns_lookup_timeout_returns_without_waiting_for_resolver(self):
        release_lookup = threading.Event()

        def slow_lookup(*_args, **_kwargs):
            release_lookup.wait(timeout=1)
            return []

        with mock.patch(
            "src.dns.socket.getaddrinfo",
            side_effect=slow_lookup,
        ):
            start = time.monotonic()
            results = getaddrinfo_with_timeout(
                "proxy.example", 443, timeout=0.02
            )
            elapsed = time.monotonic() - start
            release_lookup.set()
        self.assertEqual(results, [])
        self.assertLess(elapsed, 0.5)

    def test_reality_skips_incompatible_plain_tls_precheck(self):
        reality = ConfigParser.parse_config_line(
            "vless://uuid@proxy.example:443?security=reality"
        )
        self.assertFalse(TCPPreChecker._needs_tls(reality))


if __name__ == "__main__":
    unittest.main()
