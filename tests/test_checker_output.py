import os
import tempfile
import unittest
from ipaddress import IPv4Network, IPv6Network
from unittest import mock

from src.iran_networks import IranNetworkRegistry
from src.parser import ConfigParser
from src.xray_validator import E2ETestResult
from v2ray_checker import ConfigCheckerBot


class CheckerOutputTests(unittest.TestCase):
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

    def test_saves_named_results_and_filters_iran_to_verified_configs(self):
        bot = self.make_bot()
        bot.total_fetched = 1
        bot.tcp_passed_configs = [self.config]
        bot.working_configs = [
            (self.config, 44.6, "203.0.113.8", "5.10.0.4"),
            (self.config, 44.6, "203.0.113.8", "5.10.0.4"),
        ]
        bot.iran_origin_verified = True
        bot.iran_registry = IranNetworkRegistry(
            [IPv4Network("5.10.0.0/24")]
        )

        bot.save_results()

        with open(self.result_path, encoding="utf-8") as handle:
            result = handle.read()
        with open(self.iran_path, encoding="utf-8") as handle:
            iran = handle.read()
        named = "🇩🇪 DE | 203.0.113.8 | 45ms"
        self.assertIn("# V2Ray Config Checker Results", result)
        self.assertEqual(result.count("vless://"), 1)
        self.assertIn(named, result)
        self.assertEqual(iran.count("vless://"), 1)
        self.assertIn(named, iran)

    def test_saves_configs_split_by_port_and_security_and_removes_stale_groups(self):
        bot = self.make_bot()
        no_security = ConfigParser.parse_config_line(
            "vmess://eyJhZGQiOiJub25lLmV4YW1wbGUiLCJwb3J0Ijo4MCwiaWQiOiJ1dWlkIiwidGxzIjoiIn0=#old"
        )
        self.assertIsNotNone(no_security)
        bot.working_configs = [
            (self.config, 40.0, "203.0.113.8", "5.10.0.4"),
            (no_security, 50.0, "203.0.113.9", "5.10.0.5"),
        ]
        os.makedirs(self.port_directory)
        os.makedirs(self.security_directory)
        with open(os.path.join(self.port_directory, "99.txt"), "w", encoding="utf-8") as handle:
            handle.write("stale")
        with open(os.path.join(self.security_directory, "reality.txt"), "w", encoding="utf-8") as handle:
            handle.write("stale")

        bot.save_results()

        with open(os.path.join(self.port_directory, "443.txt"), encoding="utf-8") as handle:
            self.assertIn("vless://", handle.read())
        with open(os.path.join(self.port_directory, "80.txt"), encoding="utf-8") as handle:
            self.assertIn("vmess://", handle.read())
        with open(os.path.join(self.security_directory, "tls.txt"), encoding="utf-8") as handle:
            self.assertIn("vless://", handle.read())
        with open(os.path.join(self.security_directory, "none.txt"), encoding="utf-8") as handle:
            self.assertIn("vmess://", handle.read())
        self.assertFalse(os.path.exists(os.path.join(self.port_directory, "99.txt")))
        self.assertFalse(os.path.exists(os.path.join(self.security_directory, "reality.txt")))

    def test_results_exclude_ports_outside_allowlist(self):
        bot = self.make_bot()
        disallowed = ConfigParser.parse_config_line(
            "vless://uuid-disallowed@proxy.example:8388?security=tls"
        )
        bot.iran_origin_verified = True
        bot.iran_registry = IranNetworkRegistry(
            [IPv4Network("5.10.0.0/24")]
        )
        bot.working_configs = [
            (self.config, 40.0, "203.0.113.8", "5.10.0.4"),
            (disallowed, 30.0, "203.0.113.9", "5.10.0.5"),
        ]

        bot.save_results()

        with open(self.result_path, encoding="utf-8") as handle:
            result = handle.read()
        with open(self.iran_path, encoding="utf-8") as handle:
            iran = handle.read()
        self.assertEqual(result.count("vless://"), 1)
        self.assertEqual(iran.count("vless://"), 1)
        self.assertNotIn("uuid-disallowed", result)
        self.assertNotIn("uuid-disallowed", iran)
        self.assertTrue(os.path.exists(os.path.join(self.port_directory, "443.txt")))
        self.assertFalse(os.path.exists(os.path.join(self.port_directory, "8388.txt")))

    def test_keeps_fastest_config_per_ip_or_domain_and_id(self):
        bot = self.make_bot()
        same_ip = ConfigParser.parse_config_line(
            "vless://uuid-two@other.example:443?security=tls"
        )
        same_domain_and_id = ConfigParser.parse_config_line(
            "vless://uuid@proxy.example:443?security=tls"
        )
        different = ConfigParser.parse_config_line(
            "vless://uuid-three@unique.example:443?security=tls"
        )
        bot.working_configs = [
            (self.config, 50.0, "203.0.113.8", "5.10.0.4"),
            (same_ip, 70.0, "203.0.113.8", "5.10.0.4"),
            (same_domain_and_id, 60.0, "203.0.113.9", "5.10.0.4"),
            (different, 40.0, "203.0.113.10", "5.10.0.4"),
        ]

        bot.save_results()

        with open(self.result_path, encoding="utf-8") as handle:
            result = handle.read()
        self.assertIn("# Working configs: 2", result)
        self.assertEqual(result.count("vless://"), 2)
        self.assertIn("uuid-three@", result)
        self.assertNotIn("uuid-two@", result)

    def test_non_iranian_origin_clears_iran_file(self):
        bot = self.make_bot()
        bot.iran_registry = IranNetworkRegistry(
            [IPv4Network("5.10.0.0/24")]
        )
        bot.working_configs = [
            (self.config, 40.0, "203.0.113.8", "5.10.0.4")
        ]
        bot.iran_origin_verified = False
        with open(self.iran_path, "w", encoding="utf-8") as handle:
            handle.write("stale config")

        bot.save_results()

        with open(self.iran_path, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "")

    def test_unverified_proxy_exit_is_excluded_and_result_header_is_preserved(self):
        bot = self.make_bot()
        bot.iran_registry = IranNetworkRegistry(
            [IPv4Network("5.10.0.0/24")]
        )
        bot.iran_origin_verified = True
        bot.working_configs = [
            (self.config, 40.0, "203.0.113.8", "8.8.8.8")
        ]

        bot.save_results()

        with open(self.iran_path, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "")
        with open(self.result_path, encoding="utf-8") as handle:
            self.assertIn("vless://", handle.read())

    def test_verified_ipv6_exit_can_be_included(self):
        bot = self.make_bot()
        bot.iran_origin_verified = True
        bot.iran_registry = IranNetworkRegistry(
            [IPv6Network("2001:db8:1234::/48")]
        )
        bot.working_configs = [
            (self.config, 35.0, "2001:db8::8", "2001:db8:1234::4")
        ]

        bot.save_results()

        with open(self.iran_path, encoding="utf-8") as handle:
            contents = handle.read()
        self.assertIn("2001:db8::8", contents)

    def test_run_integration_saves_only_completed_e2e_result(self):
        bot = self.make_bot()
        bot.deadline_seconds = 0
        bot.source_manager.get_configs_with_fallback = lambda: [self.config]
        bot.tcp_checker.test_config_tcp = lambda _config: (True, "TCP OK")

        def verify(config):
            self.assertEqual(config.resolved_ip, "203.0.113.8")
            return E2ETestResult(True, 55.0, "5.10.0.4")

        bot.xray_validator.test_config_e2e = verify
        bot.iran_registry = IranNetworkRegistry(
            [IPv4Network("5.10.0.0/24")]
        )
        bot.iran_origin_verified = True

        with (
            mock.patch(
                "v2ray_checker.IranNetworkRegistry.from_official_feed",
                return_value=bot.iran_registry,
            ),
            mock.patch("v2ray_checker.verify_iranian_origin", return_value=True),
            mock.patch("v2ray_checker.resolve_server_ip", return_value="203.0.113.8"),
        ):
            self.assertEqual(bot.run(), 0)

        with open(self.result_path, encoding="utf-8") as handle:
            self.assertIn("🇩🇪 DE | 203.0.113.8 | 55ms", handle.read())
        with open(self.iran_path, encoding="utf-8") as handle:
            self.assertIn("vless://", handle.read())


if __name__ == "__main__":
    unittest.main()
