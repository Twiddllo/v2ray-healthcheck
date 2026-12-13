import http.client
import ipaddress
import json
import os
import signal
import socket
import statistics
import subprocess
import tempfile
import time
import urllib.request
from dataclasses import dataclass
from typing import Tuple

from .parser import ProxyConfig


class XrayConfigBuilder:
    @staticmethod
    def _tls_settings(proxy: ProxyConfig) -> dict:
        return {
            "serverName": proxy.sni or proxy.host or proxy.server,
            "fingerprint": proxy.fp or "chrome",
        }

    @staticmethod
    def build_config(
        proxy: ProxyConfig,
        local_port: int = 10808,
        http_port: int = 10809,
    ) -> dict:
        inbound = {
            "listen": "127.0.0.1",
            "port": local_port,
            "protocol": "socks",
            "settings": {
                "auth": "noauth",
                "udp": True,
            },
            "sniffing": {
                "enabled": True,
                "destOverride": ["http", "tls"],
            },
        }
        http_inbound = {
            "listen": "127.0.0.1",
            "port": http_port,
            "protocol": "http",
            "settings": {},
        }

        outbound = XrayConfigBuilder._build_outbound(proxy)

        return {
            "log": {"loglevel": "error"},
            "inbounds": [inbound, http_inbound],
            "outbounds": [outbound],
        }

    @staticmethod
    def _build_outbound(proxy: ProxyConfig) -> dict:
        builders = {
            'vless': XrayConfigBuilder._build_vless_outbound,
            'vmess': XrayConfigBuilder._build_vmess_outbound,
            'ss': XrayConfigBuilder._build_ss_outbound,
            'trojan': XrayConfigBuilder._build_trojan_outbound,
        }
        builder = builders.get(proxy.protocol)
        if not builder:
            raise ValueError(f"Unsupported protocol: {proxy.protocol}")
        return builder(proxy)

    @staticmethod
    def _stream_settings(proxy: ProxyConfig) -> dict:
        network = proxy.network or "tcp"
        stream_settings = {"network": network}
        security = (proxy.security or '').lower()

        if proxy.tls or security in ('tls', 'xtls', 'reality'):
            tls_settings = XrayConfigBuilder._tls_settings(proxy)

            if security == 'reality' and proxy.pbk:
                tls_settings["publicKey"] = proxy.pbk
                if proxy.sid:
                    tls_settings["shortId"] = proxy.sid
                tls_settings["spiderX"] = proxy.path or "/"
                stream_settings["security"] = "reality"
                stream_settings["realitySettings"] = tls_settings
            else:
                stream_settings["security"] = "tls"
                stream_settings["tlsSettings"] = tls_settings

        if network == 'ws':
            stream_settings["wsSettings"] = {
                "path": proxy.path or "/",
                "headers": {"Host": proxy.host or proxy.server},
            }
        elif network == 'grpc':
            stream_settings["grpcSettings"] = {
                "serviceName": proxy.path or "",
                "multiMode": False,
            }
        elif network == 'h2':
            stream_settings["httpSettings"] = {
                "path": proxy.path or "/",
                "host": [proxy.host or proxy.server],
            }

        return stream_settings

    @staticmethod
    def _build_vless_outbound(proxy: ProxyConfig) -> dict:
        return {
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": proxy.resolved_ip or proxy.server,
                    "port": proxy.port,
                    "users": [{
                        "id": proxy.uuid,
                        "encryption": "none",
                        "flow": proxy.flow or "",
                    }],
                }],
            },
            "streamSettings": XrayConfigBuilder._stream_settings(proxy),
            "tag": "proxy",
        }

    @staticmethod
    def _build_vmess_outbound(proxy: ProxyConfig) -> dict:
        return {
            "protocol": "vmess",
            "settings": {
                "vnext": [{
                    "address": proxy.resolved_ip or proxy.server,
                    "port": proxy.port,
                    "users": [{
                        "id": proxy.uuid,
                        "alterId": proxy.alter_id or 0,
                        "security": "auto",
                    }],
                }],
            },
            "streamSettings": XrayConfigBuilder._stream_settings(proxy),
            "tag": "proxy",
        }

    @staticmethod
    def _build_ss_outbound(proxy: ProxyConfig) -> dict:
        return {
            "protocol": "shadowsocks",
            "settings": {
                "servers": [{
                    "address": proxy.resolved_ip or proxy.server,
                    "port": proxy.port,
                    "method": proxy.method or "aes-256-gcm",
                    "password": proxy.password or "",
                }],
            },
            "tag": "proxy",
        }

    @staticmethod
    def _build_trojan_outbound(proxy: ProxyConfig) -> dict:
        stream_settings = XrayConfigBuilder._stream_settings(proxy)
        stream_settings["security"] = "tls"
        stream_settings["tlsSettings"] = XrayConfigBuilder._tls_settings(proxy)

        return {
            "protocol": "trojan",
            "settings": {
                "servers": [{
                    "address": proxy.resolved_ip or proxy.server,
                    "port": proxy.port,
                    "password": proxy.password,
                }],
            },
            "streamSettings": stream_settings,
            "tag": "proxy",
        }


@dataclass
class E2ETestResult:
    success: bool
    latency_ms: float = -1.0
    exit_ip: str = ""


class XrayValidator:
    IP_ENDPOINTS = (
        "https://api.ipify.org",
        "https://checkip.amazonaws.com",
        "https://icanhazip.com",
    )
    SITE_ENDPOINTS = (
        "https://telegram.org/",
        "https://www.instagram.com/",
        "https://www.youtube.com/generate_204",
        "https://www.cloudflare.com/cdn-cgi/trace",
        "https://www.reddit.com/",
    )
    REQUIRED_SITE_ENDPOINT = "https://mci.ir/"
    MIN_SITE_SUCCESSES = 4

    def __init__(self, xray_path: str = "xray", startup_delay: float = 0.25):
        self.xray_path = xray_path
        self.startup_delay = startup_delay
        self.timeout = float(os.environ.get('XRAY_TEST_TIMEOUT', '10'))
        self.startup_timeout = float(os.environ.get('XRAY_STARTUP_TIMEOUT', '4'))

    def test_config_with_xray(self, proxy: ProxyConfig) -> Tuple[bool, float]:
        result = self.test_config_e2e(proxy)
        return result.success, result.latency_ms

    def test_config_e2e(self, proxy: ProxyConfig) -> E2ETestResult:
        process = None
        config_path = None

        try:
            socks_port, http_port = self._find_free_ports(2)
            config = XrayConfigBuilder.build_config(proxy, socks_port, http_port)

            with tempfile.NamedTemporaryFile(
                mode='w',
                suffix='.json',
                delete=False,
            ) as handle:
                json.dump(config, handle)
                config_path = handle.name

            popen_kwargs = {
                'stdout': subprocess.DEVNULL,
                'stderr': subprocess.DEVNULL,
            }
            if os.name == 'nt':
                popen_kwargs['creationflags'] = subprocess.CREATE_NO_WINDOW
            else:
                popen_kwargs['start_new_session'] = True

            process = subprocess.Popen(
                [self.xray_path, 'run', '-c', config_path],
                **popen_kwargs,
            )

            if not self._wait_for_startup(process, (socks_port, http_port)):
                return E2ETestResult(False)

            return self._verify_proxy_egress(http_port)
        except (OSError, ValueError, subprocess.SubprocessError):
            return E2ETestResult(False)
        finally:
            if process is not None:
                self._stop_process(process)
            if config_path:
                try:
                    os.unlink(config_path)
                except OSError:
                    pass

    @staticmethod
    def _stop_process(process: subprocess.Popen) -> None:
        try:
            if os.name == 'nt':
                process.terminate()
            else:
                # start_new_session=True made xray a group leader, so its
                # group id equals its pid.
                os.killpg(process.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                process.terminate()
            except OSError:
                pass

        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            try:
                if os.name == 'nt':
                    process.kill()
                else:
                    os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                pass
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass

    @staticmethod
    def _find_free_ports(count: int) -> Tuple[int, ...]:
        sockets = []
        try:
            for _ in range(count):
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.bind(('127.0.0.1', 0))
                sockets.append(sock)
            return tuple(sock.getsockname()[1] for sock in sockets)
        finally:
            for sock in sockets:
                sock.close()

    def _fetch_ip_through_proxy(
        self, proxy_port: int, endpoint: str
    ) -> Tuple[str, float]:
        proxy_url = f"http://127.0.0.1:{proxy_port}"
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler(
                {"http": proxy_url, "https": proxy_url}
            )
        )
        request = urllib.request.Request(
            endpoint,
            headers={"User-Agent": "v2ray-healthcheck/1.0"},
        )
        start = time.perf_counter()
        with opener.open(request, timeout=self.timeout) as response:
            body = response.read(128).decode("ascii").strip()
        observed_ip = str(ipaddress.ip_address(body))
        return observed_ip, (time.perf_counter() - start) * 1000

    def _verify_proxy_egress(self, proxy_port: int) -> E2ETestResult:
        exit_ips = []
        latencies = []
        for endpoint in self.IP_ENDPOINTS:
            for attempt in range(2):
                try:
                    observed_ip, latency = self._fetch_ip_through_proxy(
                        proxy_port, endpoint
                    )
                    break
                except (
                    http.client.HTTPException,
                    OSError,
                    ValueError,
                    UnicodeError,
                ):
                    if attempt == 1:
                        return E2ETestResult(False)
                    time.sleep(0.25)
            else:
                return E2ETestResult(False)
            exit_ips.append(observed_ip)
            latencies.append(latency)

        if not exit_ips or len(set(exit_ips)) != 1:
            return E2ETestResult(False)
        if not self._verify_site_access(proxy_port):
            return E2ETestResult(False)
        return E2ETestResult(True, statistics.median(latencies), exit_ips[0])

    def _verify_site_access(self, proxy_port: int) -> bool:
        if not self._site_is_reachable_through_proxy(
            proxy_port, self.REQUIRED_SITE_ENDPOINT
        ):
            return False

        successes = 0
        failures = 0
        max_failures = len(self.SITE_ENDPOINTS) - self.MIN_SITE_SUCCESSES
        for endpoint in self.SITE_ENDPOINTS:
            if self._site_is_reachable_through_proxy(proxy_port, endpoint):
                successes += 1
                if successes >= self.MIN_SITE_SUCCESSES:
                    return True
            else:
                failures += 1
                if failures > max_failures:
                    return False
        return successes >= self.MIN_SITE_SUCCESSES

    def _site_is_reachable_through_proxy(
        self, proxy_port: int, endpoint: str
    ) -> bool:
        proxy_url = f"http://127.0.0.1:{proxy_port}"
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler(
                {"http": proxy_url, "https": proxy_url}
            )
        )
        request = urllib.request.Request(
            endpoint,
            headers={"User-Agent": "v2ray-healthcheck/1.0"},
        )
        try:
            with opener.open(request, timeout=self.timeout) as response:
                return 200 <= response.getcode() < 400
        except (http.client.HTTPException, OSError, ValueError):
            return False

    def _wait_for_startup(
        self, process: subprocess.Popen, ports: Tuple[int, ...]
    ) -> bool:
        deadline = time.perf_counter() + self.startup_timeout
        time.sleep(self.startup_delay)
        while time.perf_counter() < deadline:
            if process.poll() is not None:
                return False
            if all(self._probe_local_port(port) for port in ports):
                return True
            time.sleep(0.1)
        return False

    @staticmethod
    def _probe_local_port(port: int) -> bool:
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.4):
                return True
        except OSError:
            return False
