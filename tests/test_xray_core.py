import base64
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from src.parser import ConfigParser
from src.xray_validator import XrayConfigBuilder, XrayValidator


class XrayCoreStartupTests(unittest.TestCase):
    def test_core_starts_local_inbounds_for_supported_protocols(self):
        xray_path = os.environ.get("XRAY_PATH") or shutil.which("xray")
        if not xray_path:
            self.skipTest("Xray core is not installed")

        samples = {
            "vless": (
                "vless://00000000-0000-0000-0000-000000000001"
                "@192.0.2.1:443?security=tls&sni=example.invalid"
            ),
            "vmess": "vmess://"
            + base64.b64encode(
                json.dumps(
                    {
                        "add": "192.0.2.1",
                        "port": "443",
                        "id": "00000000-0000-0000-0000-000000000001",
                        "aid": "0",
                        "net": "tcp",
                        "tls": "tls",
                    }
                ).encode("utf-8")
            ).decode("ascii"),
            "ss": "ss://YWVzLTI1Ni1nY206cGFzcw==@192.0.2.1:8388",
            "trojan": "trojan://password@192.0.2.1:443?sni=example.invalid",
        }

        for index, (protocol, link) in enumerate(samples.items()):
            with self.subTest(protocol=protocol):
                proxy = ConfigParser.parse_config_line(link)
                self.assertIsNotNone(proxy)
                ports = XrayValidator._find_free_ports(2)
                config = XrayConfigBuilder.build_config(proxy, *ports)
                self._assert_core_started(xray_path, config, ports)

    def _assert_core_started(self, xray_path, config, ports):
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "xray.json"
            config_path.write_text(json.dumps(config), encoding="utf-8")
            process = subprocess.Popen(
                [xray_path, "run", "-c", str(config_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                start_new_session=(os.name != "nt"),
                creationflags=(
                    subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
                ),
            )
            ready = False
            deadline = time.monotonic() + 5
            try:
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        break
                    try:
                        for port in ports:
                            with socket.create_connection(
                                ("127.0.0.1", port), timeout=0.2
                            ):
                                pass
                        ready = True
                        break
                    except OSError:
                        time.sleep(0.1)
            finally:
                if process.poll() is None:
                    XrayValidator._stop_process(process)
                try:
                    output, _ = process.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    output, _ = process.communicate(timeout=2)

            self.assertTrue(ready, output[-1000:])


if __name__ == "__main__":
    unittest.main()
