import io
import json
import os
import shutil
import stat
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

from src.parser import ConfigParser, ProxyConfig
from src.xray_validator import E2ETestResult, XrayConfigBuilder, XrayValidator


def build_outbound(line: str) -> dict:
    proxy = ConfigParser.parse_config_line(line)
    assert proxy is not None
    config = XrayConfigBuilder.build_config(proxy, 10808, 10809)
    return config["outbounds"][0]


class ConfigBuilderTransportTests(unittest.TestCase):
    def test_ws_grpc_httpupgrade_xhttp_and_kcp_settings(self):
        ws = build_outbound(
            "vless://uuid@proxy.example:443?security=tls&type=ws"
            "&path=%2Fws&host=cdn.example&alpn=h2%2Chttp%2F1.1#ws"
        )
        self.assertEqual(ws["streamSettings"]["network"], "ws")
        self.assertEqual(ws["streamSettings"]["wsSettings"]["path"], "/ws")
        self.assertEqual(
            ws["streamSettings"]["wsSettings"]["headers"]["Host"], "cdn.example"
        )
        self.assertEqual(
            ws["streamSettings"]["tlsSettings"]["alpn"], ["h2", "http/1.1"]
        )

        grpc = build_outbound(
            "vless://uuid@proxy.example:443?security=tls&type=grpc"
            "&serviceName=my-service&mode=multi"
        )
        self.assertEqual(
            grpc["streamSettings"]["grpcSettings"]["serviceName"], "my-service"
        )
        self.assertTrue(grpc["streamSettings"]["grpcSettings"]["multiMode"])

        upgrade = build_outbound(
            "vless://uuid@proxy.example:80?security=none&type=httpupgrade"
            "&path=%2Fup&host=cdn.example"
        )
        self.assertEqual(
            upgrade["streamSettings"]["httpupgradeSettings"],
            {"path": "/up", "host": "cdn.example"},
        )

        xhttp = build_outbound(
            "vless://uuid@proxy.example:443?security=tls&type=xhttp"
            "&path=%2Fx&host=cdn.example&mode=stream-one"
        )
        self.assertEqual(
            xhttp["streamSettings"]["xhttpSettings"],
            {"path": "/x", "host": "cdn.example", "mode": "stream-one"},
        )

        kcp = build_outbound(
            "vless://uuid@proxy.example:443?security=tls&type=kcp"
            "&headerType=none&path=seed-value"
        )
        self.assertEqual(kcp["streamSettings"]["kcpSettings"]["seed"], "seed-value")

    def test_raw_http_header_and_reality_fields(self):
        raw = build_outbound(
            "vless://uuid@proxy.example:80?security=none&type=raw"
            "&headerType=http&path=%2Fraw&host=cdn.example"
        )
        raw_header = raw["streamSettings"]["rawSettings"]["header"]
        self.assertEqual(raw_header["type"], "http")
        self.assertEqual(raw_header["request"]["path"], ["/raw"])
        self.assertEqual(raw_header["request"]["headers"]["Host"], ["cdn.example"])

        reality = build_outbound(
            "vless://uuid@proxy.example:443?security=reality&pbk=key&sid=1234"
            "&spx=%2Fspider&sni=www.cloudflare.com&fp=firefox&flow=xtls-rprx-vision"
            "&encryption=none"
        )
        stream = reality["streamSettings"]
        self.assertEqual(stream["security"], "reality")
        self.assertEqual(stream["realitySettings"]["publicKey"], "key")
        self.assertEqual(stream["realitySettings"]["shortId"], "1234")
        self.assertEqual(stream["realitySettings"]["spiderX"], "/spider")
        self.assertEqual(stream["realitySettings"]["fingerprint"], "firefox")
        user = reality["settings"]["vnext"][0]["users"][0]
        self.assertEqual(user["flow"], "xtls-rprx-vision")
        self.assertEqual(user["encryption"], "none")

    def test_vmess_and_trojan_outbound_options(self):
        payload = {
            "add": "proxy.example",
            "port": "443",
            "id": "uuid",
            "aid": "0",
            "net": "ws",
            "path": "/ws",
            "host": "cdn.example",
            "tls": "tls",
            "sni": "sni.example",
            "scy": "chacha20-poly1305",
        }
        import base64

        link = "vmess://" + base64.b64encode(
            json.dumps(payload).encode("utf-8")
        ).decode("ascii")
        vmess = build_outbound(link)
        user = vmess["settings"]["vnext"][0]["users"][0]
        self.assertEqual(user["security"], "chacha20-poly1305")
        self.assertEqual(vmess["streamSettings"]["wsSettings"]["path"], "/ws")

        trojan = build_outbound("trojan://password@proxy.example:443")
        self.assertEqual(trojan["streamSettings"]["security"], "tls")
        self.assertEqual(
            trojan["streamSettings"]["tlsSettings"]["serverName"], "proxy.example"
        )

        trojan_reality = build_outbound(
            "trojan://password@proxy.example:443?security=reality"
            "&pbk=key&sid=abcd&sni=www.cloudflare.com"
        )
        self.assertEqual(trojan_reality["streamSettings"]["security"], "reality")
        self.assertEqual(
            trojan_reality["streamSettings"]["realitySettings"]["publicKey"], "key"
        )

    def test_builder_rejects_incomplete_or_unsupported_configs(self):
        bad_configs = [
            ProxyConfig("vless", "n", "proxy.example", 443, "raw"),
            ProxyConfig("trojan", "n", "proxy.example", 443, "raw"),
            ProxyConfig("ss", "n", "proxy.example", 443, "raw", password=""),
            ProxyConfig(
                "vless",
                "n",
                "proxy.example",
                0,
                "raw",
                uuid="uuid",
            ),
            ProxyConfig(
                "vless",
                "n",
                "proxy.example",
                443,
                "raw",
                uuid="uuid",
                network="h2",
            ),
        ]
        for config in bad_configs:
            with self.subTest(protocol=config.protocol, network=config.network):
                with self.assertRaises(ValueError):
                    XrayConfigBuilder.build_config(config)


class XrayLifecycleAndScoringTests(unittest.TestCase):
    def setUp(self):
        self.proxy = ConfigParser.parse_config_line(
            "vless://00000000-0000-0000-0000-000000000001"
            "@192.0.2.1:443?security=tls&sni=example.invalid"
        )
        assert self.proxy is not None

    def test_port_allocator_is_thread_safe_and_releases_leases(self):
        allocations = []

        def allocate():
            ports = XrayValidator._allocate_ports(2)
            allocations.append(ports)
            return ports

        try:
            with ThreadPoolExecutor(max_workers=8) as executor:
                list(executor.map(lambda _: allocate(), range(16)))
            all_ports = [port for pair in allocations for port in pair]
            self.assertEqual(len(all_ports), len(set(all_ports)))
            self.assertEqual(len(all_ports), 32)
        finally:
            for ports in allocations:
                XrayValidator._release_ports(ports)
        for ports in allocations:
            for port in ports:
                self.assertNotIn(port, XrayValidator._RESERVED_PORTS)

    def test_subprocess_environment_is_minimal(self):
        with mock.patch.dict(
            os.environ,
            {
                "PATH": "/usr/bin",
                "GITHUB_TOKEN": "secret-token",
                "AWS_SECRET_ACCESS_KEY": "secret-key",
                "HOME": "/tmp/home",
            },
            clear=True,
        ):
            env = XrayValidator._sanitized_environment()
        self.assertEqual(env["PATH"], "/usr/bin")
        self.assertNotIn("GITHUB_TOKEN", env)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", env)

    def test_startup_failure_cleans_config_file_and_ports(self):
        captured = {}

        class FakeProcess:
            def __init__(self, args, **kwargs):
                self.args = args
                self.kwargs = kwargs
                self.pid = 12345
                self.returncode = 1
                self.stderr = io.BytesIO(b"failed to start")
                config_path = args[args.index("-c") + 1]
                with open(config_path, encoding="utf-8") as handle:
                    built = json.load(handle)
                captured["ports"] = tuple(
                    inbound["port"] for inbound in built["inbounds"]
                )
                captured["path"] = config_path
                if os.name != "nt":
                    captured["mode"] = stat.S_IMODE(os.stat(config_path).st_mode)

            def poll(self):
                return self.returncode

            def wait(self, timeout=None):
                return self.returncode

            def terminate(self):
                pass

            def kill(self):
                pass

        validator = XrayValidator()
        with mock.patch(
            "src.xray_validator.subprocess.Popen",
            side_effect=lambda args, **kwargs: FakeProcess(args, **kwargs),
        ):
            result = validator.test_config_e2e(self.proxy)
        self.assertFalse(result.success)
        self.assertEqual(result.failure_reason, "startup_exit_1")
        self.assertFalse(os.path.exists(captured["path"]))
        if os.name != "nt":
            self.assertEqual(captured["mode"], 0o600)
        for port in captured["ports"]:
            self.assertNotIn(port, XrayValidator._RESERVED_PORTS)

    def _run_with_mocked_proxy(self, validator, site_result, egress=None):
        egress = egress or E2ETestResult(
            True,
            12.0,
            "5.10.0.4",
            exit_ip_consistent=True,
            reliability=1.0,
        )

        class FakeProcess:
            pid = 23456
            returncode = 0
            stderr = io.BytesIO(b"")

            def poll(self):
                return None

            def wait(self, timeout=None):
                return 0

            def terminate(self):
                pass

            def kill(self):
                pass

        with (
            mock.patch("src.xray_validator.subprocess.Popen", return_value=FakeProcess()),
            mock.patch.object(validator, "_wait_for_startup", return_value=True),
            mock.patch.object(validator, "_stop_process", return_value=None),
            mock.patch.object(validator, "_verify_proxy_egress", return_value=egress),
            mock.patch.object(validator, "_evaluate_site_access", return_value=site_result),
        ):
            return validator.test_config_e2e(self.proxy)

    def test_scoring_allows_partial_optional_site_failures(self):
        validator = XrayValidator()
        validator.begin()
        result = self._run_with_mocked_proxy(
            validator,
            {
                "general_passed": 4,
                "general_total": 6,
                "mci_reachable": False,
                "site_results": {},
                "cancelled": False,
            },
        )
        self.assertTrue(result.success)
        self.assertAlmostEqual(result.score, 66.7, places=1)
        self.assertFalse(result.mci_reachable)

        result = self._run_with_mocked_proxy(
            validator,
            {
                "general_passed": 3,
                "general_total": 6,
                "mci_reachable": True,
                "site_results": {},
                "cancelled": False,
            },
        )
        self.assertFalse(result.success)
        self.assertEqual(result.failure_reason, "score_below_threshold")

        validator.min_score = 0
        result = self._run_with_mocked_proxy(
            validator,
            {
                "general_passed": 0,
                "general_total": 6,
                "mci_reachable": True,
                "site_results": {},
                "cancelled": False,
            },
        )
        self.assertTrue(result.success)

        validator.require_mci = True
        result = self._run_with_mocked_proxy(
            validator,
            {
                "general_passed": 6,
                "general_total": 6,
                "mci_reachable": False,
                "site_results": {},
                "cancelled": False,
            },
        )
        self.assertFalse(result.success)
        self.assertEqual(result.failure_reason, "mci_unreachable")

    def test_site_evaluation_keeps_mci_separate_from_general_score(self):
        validator = XrayValidator()
        validator.begin()
        validator._site_is_reachable_through_proxy = (
            lambda _port, endpoint: endpoint != validator.SITE_ENDPOINTS[0]
        )
        result = validator._evaluate_site_access(10809)
        self.assertEqual(result["general_passed"], 5)
        self.assertEqual(result["general_total"], 6)
        self.assertTrue(result["mci_reachable"])
        self.assertFalse(result["cancelled"])

    def test_egress_accepts_quorum_when_one_endpoint_is_unavailable(self):
        validator = XrayValidator()
        validator.begin()

        def fetch(_port, endpoint):
            if endpoint == validator.IP_ENDPOINTS[0]:
                raise TimeoutError("down")
            return "5.10.0.4", 20.0

        validator._fetch_ip_through_proxy = fetch
        with mock.patch("src.xray_validator.time.sleep"):
            result = validator._verify_proxy_egress(10809)
        self.assertTrue(result.success)
        self.assertEqual(result.exit_ip, "5.10.0.4")
        self.assertTrue(result.exit_ip_consistent)
        self.assertLessEqual(result.reliability, 1.0)

    def test_cancelled_validator_does_not_start_process(self):
        validator = XrayValidator()
        validator.close()
        with mock.patch("src.xray_validator.subprocess.Popen") as popen:
            result = validator.test_config_e2e(self.proxy)
        self.assertFalse(result.success)
        self.assertEqual(result.failure_reason, "cancelled")
        popen.assert_not_called()

    def test_optional_download_measurement_requires_https(self):
        validator = XrayValidator()
        validator.download_bytes = 1024
        opener = mock.MagicMock()
        opener.open.return_value = io.BytesIO(b"x" * 1024)
        with mock.patch(
            "src.xray_validator.urllib.request.build_opener", return_value=opener
        ):
            mbps = validator._measure_download_throughput(10809)
        self.assertIsNotNone(mbps)
        self.assertGreater(mbps, 0)

        validator.download_url = "http://insecure.example/{bytes}"
        self.assertIsNone(validator._measure_download_throughput(10809))

    def test_actual_xray_process_is_reaped_and_ports_released(self):
        xray_path = os.environ.get("XRAY_PATH") or shutil.which("xray")
        if not xray_path:
            self.skipTest("Xray core is not installed")
        validator = XrayValidator(xray_path=xray_path)
        validator.begin()
        egress = E2ETestResult(
            True,
            15.0,
            "5.10.0.4",
            exit_ip_consistent=True,
            reliability=1.0,
        )
        with (
            mock.patch.object(validator, "_verify_proxy_egress", return_value=egress),
            mock.patch.object(
                validator,
                "_evaluate_site_access",
                return_value={
                    "general_passed": 6,
                    "general_total": 6,
                    "mci_reachable": True,
                    "site_results": {},
                    "cancelled": False,
                },
            ),
        ):
            result = validator.test_config_e2e(self.proxy)
        self.assertTrue(result.success, result.failure_reason)
        self.assertEqual(result.score, 100.0)
        self.assertEqual(validator._active_processes, set())


if __name__ == "__main__":
    unittest.main()
