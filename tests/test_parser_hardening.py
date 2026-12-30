import base64
import contextlib
import io
import json
import unittest
from unittest import mock

from src.config_sources import ConfigSourceManager
from src.parser import ConfigParser


class ParserEdgeCaseTests(unittest.TestCase):
    def test_decodes_url_encoded_credentials_and_unicode_names(self):
        vless = ConfigParser.parse_config_line(
            "vless://user%40example.com@proxy.example:443"
            "?security=tls&sni=proxy.example#%F0%9F%87%A9%F0%9F%87%AA%20Deutsch"
        )
        self.assertIsNotNone(vless)
        self.assertEqual(vless.uuid, "user@example.com")
        self.assertEqual(vless.name, "🇩🇪 Deutsch")

        trojan = ConfigParser.parse_config_line(
            "trojan://p%40ss%3Aword@proxy.example:443?sni=proxy.example"
        )
        self.assertIsNotNone(trojan)
        self.assertEqual(trojan.password, "p@ss:word")
        self.assertEqual(trojan.security, "tls")
        self.assertTrue(trojan.tls)

        shadowsocks = ConfigParser.parse_config_line(
            "ss://aes-256-gcm:p%40ss@proxy.example:8388#name%20x"
        )
        self.assertIsNotNone(shadowsocks)
        self.assertEqual(shadowsocks.password, "p@ss")
        self.assertEqual(shadowsocks.name, "name x")
        self.assertEqual(shadowsocks.security, "none")

    def test_parses_ipv6_servers(self):
        config = ConfigParser.parse_config_line(
            "vless://uuid@[2001:db8::1]:443?security=tls&sni=proxy.example"
        )
        self.assertIsNotNone(config)
        self.assertEqual(config.server, "2001:db8::1")
        self.assertEqual(config.port, 443)

    def test_parses_vmess_metadata_and_transport_options(self):
        payload = {
            "add": "proxy.example",
            "port": "8443",
            "id": "00000000-0000-0000-0000-000000000001",
            "aid": "2",
            "net": "grpc",
            "type": "none",
            "host": "cdn.example",
            "path": "service",
            "tls": "tls",
            "sni": "sni.example",
            "alpn": "h2,http/1.1",
            "fp": "firefox",
            "scy": "aes-128-gcm",
            "ps": "vmess-name",
        }
        encoded = base64.urlsafe_b64encode(
            json.dumps(payload).encode("utf-8")
        ).decode("ascii").rstrip("=")
        config = ConfigParser.parse_config_line(f"vmess://{encoded}")
        self.assertIsNotNone(config)
        self.assertEqual(config.server, "proxy.example")
        self.assertEqual(config.port, 8443)
        self.assertEqual(config.alter_id, 2)
        self.assertEqual(config.network, "grpc")
        self.assertEqual(config.service_name, None)
        self.assertEqual(config.path, "service")
        self.assertEqual(config.sni, "sni.example")
        self.assertEqual(config.alpn, "h2,http/1.1")
        self.assertEqual(config.fp, "firefox")
        self.assertEqual(config.vmess_security, "aes-128-gcm")
        self.assertTrue(config.tls)

    def test_parses_vless_transport_and_reality_metadata(self):
        config = ConfigParser.parse_config_line(
            "vless://uuid@proxy.example:443?security=reality"
            "&type=xhttp&path=%2Fstream&host=cdn.example&mode=auto"
            "&serviceName=svc&alpn=h2%2Chttp%2F1.1&headerType=none"
            "&encryption=none&pbk=key&sid=abcd&spx=%2Fspider&fp=chrome"
            "&sni=www.cloudflare.com&flow=xtls-rprx-vision#reality"
        )
        self.assertIsNotNone(config)
        self.assertEqual(config.network, "xhttp")
        self.assertEqual(config.path, "/stream")
        self.assertEqual(config.host, "cdn.example")
        self.assertEqual(config.mode, "auto")
        self.assertEqual(config.service_name, "svc")
        self.assertEqual(config.alpn, "h2,http/1.1")
        self.assertEqual(config.pbk, "key")
        self.assertEqual(config.sid, "abcd")
        self.assertEqual(config.spider_x, "/spider")
        self.assertEqual(config.encryption, "none")

    def test_parses_httpupgrade_and_splithttp_alias(self):
        upgrade = ConfigParser.parse_config_line(
            "vless://uuid@proxy.example:80?security=none"
            "&type=httpupgrade&path=%2Fup&host=cdn.example"
        )
        self.assertIsNotNone(upgrade)
        self.assertEqual(upgrade.network, "httpupgrade")

        split = ConfigParser.parse_config_line(
            "vless://uuid@proxy.example:443?security=tls&type=splithttp"
        )
        self.assertIsNotNone(split)
        self.assertEqual(split.network, "xhttp")

    def test_rejects_unsupported_or_malformed_configs_with_reasons(self):
        cases = {
            "vless://uuid@proxy.example:443?security=weird": "unsupported_security",
            "vless://uuid@proxy.example:443?type=h2": "unsupported_network",
            "vless://uuid@proxy.example:443?type=quic": "unsupported_network",
            "vless://uuid@proxy.example:70000?security=tls": "invalid_vless_endpoint",
            "vless://@proxy.example:443?security=tls": "invalid_vless_endpoint",
            "vless://uuid@bad host:443?security=tls": "invalid_vless_endpoint",
            "vmess://not-base64": "malformed",
            "vmess://"
            + base64.b64encode(b'{"add":"x","port":443}').decode(): "invalid_vmess_endpoint",
            "ss://invalid": "invalid_ss_credentials",
            "trojan://@proxy.example:443": "invalid_trojan_endpoint",
            "http://example.invalid": "unsupported_scheme",
        }
        for line, expected_reason in cases.items():
            with self.subTest(line=line):
                config, reason = ConfigParser.parse_config_line_with_reason(line)
                self.assertIsNone(config)
                self.assertEqual(reason, expected_reason)

    def test_legacy_and_encoded_shadowsocks_forms(self):
        legacy_payload = base64.b64encode(b"chacha20-ietf-poly1305:secret@proxy.example:443").decode()
        legacy = ConfigParser.parse_config_line(f"ss://{legacy_payload}#legacy")
        self.assertIsNotNone(legacy)
        self.assertEqual(legacy.server, "proxy.example")
        self.assertEqual(legacy.port, 443)
        self.assertEqual(legacy.method, "chacha20-ietf-poly1305")
        self.assertEqual(legacy.password, "secret")

        credentials = base64.b64encode(b"aes-256-gcm:secret").decode()
        sip002 = ConfigParser.parse_config_line(
            f"ss://{credentials}@proxy.example:8388?plugin=obfs-local#sip"
        )
        self.assertIsNotNone(sip002)
        self.assertEqual(sip002.method, "aes-256-gcm")
        self.assertEqual(sip002.name, "sip")


class SourceHandlingTests(unittest.TestCase):
    def test_deduplication_tracks_stats_and_distinguishes_transport_options(self):
        lines = [
            "vless://uuid@proxy.example:443?security=tls&alpn=h2#a",
            "vless://uuid@proxy.example:443?security=tls&alpn=http%2F1.1#b",
            "vless://uuid@PROXY.EXAMPLE.:443?security=tls&alpn=h2#duplicate-name",
            "vless://uuid@proxy.example:22?security=tls#port-filtered",
            "vless://uuid@proxy.example:443?security=unknown#unsupported",
            "not-a-proxy",
        ]
        manager = ConfigSourceManager()
        configs = manager.deduplicate(lines)
        self.assertEqual(len(configs), 2)
        self.assertEqual(manager.last_stats["duplicates"], 1)
        self.assertEqual(manager.last_stats["port_filtered"], 1)
        self.assertEqual(manager.last_stats["unsupported"], 2)
        self.assertEqual(manager.last_stats["unique"], 2)

    def test_extracts_plain_and_base64_subscriptions(self):
        manager = ConfigSourceManager()
        plain = "vless://uuid@proxy.example:443?security=tls\n# comment\n"
        self.assertEqual(len(manager._extract_config_lines(plain)), 1)

        raw = (
            "trojan://password@proxy.example:443?sni=proxy.example\n"
            "ss://YWVzLTI1Ni1nY206cGFzcw==@proxy.example:8388\n"
        )
        encoded = base64.b64encode(raw.encode("utf-8")).decode("ascii")
        decoded_lines = manager._extract_config_lines(encoded)
        self.assertEqual(len(decoded_lines), 2)
        self.assertTrue(all(line.startswith(("trojan://", "ss://")) for line in decoded_lines))

        self.assertEqual(manager._try_decode_subscription("not base64!"), [])

    def test_source_fetch_rejects_non_https_and_oversized_payloads(self):
        manager = ConfigSourceManager()
        with self.assertRaises(ValueError):
            manager._fetch_source("http://example.com/configs.txt")

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self, _size):
                return b"vless://" + b"x" * 100

        with (
            mock.patch("src.config_sources.urllib.request.urlopen", return_value=FakeResponse()),
            mock.patch("src.config_sources._MAX_SOURCE_BYTES", 10),
            self.assertRaises(ValueError),
        ):
            manager._fetch_source("https://example.com/configs.txt")

    def test_source_failure_log_does_not_echo_exception_text(self):
        manager = ConfigSourceManager()
        manager.SOURCES = ["https://example.com/secret-subscription"]
        manager._fetch_source = mock.Mock(
            side_effect=RuntimeError("uuid=secret-credential-value")
        )
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(manager.fetch_all_configs(), [])
        self.assertNotIn("secret-credential-value", output.getvalue())
        self.assertIn("RuntimeError", output.getvalue())


if __name__ == "__main__":
    unittest.main()
