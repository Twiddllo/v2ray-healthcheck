import http.client
import ipaddress
import json
import os
import signal
import socket
import statistics
import subprocess
import tempfile
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from .parser import ProxyConfig

_PROCESS_STOP_LOCK = threading.Lock()
_SUPPORTED_NETWORKS = frozenset(
    {"tcp", "raw", "ws", "grpc", "httpupgrade", "xhttp", "kcp"}
)
_SAFE_XRAY_ENV_KEYS = (
    "PATH",
    "HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SYSTEMROOT",
    "SystemRoot",
    "WINDIR",
    "LANG",
    "LC_ALL",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "XRAY_LOCATION_ASSET",
)


def _env_float(
    name: str,
    default: float,
    minimum: Optional[float] = None,
    maximum: Optional[float] = None,
) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    if minimum is not None and value < minimum:
        return default
    if maximum is not None and value > maximum:
        return default
    return value


def _env_int(
    name: str,
    default: int,
    minimum: Optional[int] = None,
    maximum: Optional[int] = None,
) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    if minimum is not None and value < minimum:
        return default
    if maximum is not None and value > maximum:
        return default
    return value


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    return default


class XrayConfigBuilder:
    @staticmethod
    def _validate_proxy(proxy: ProxyConfig) -> None:
        if proxy.protocol not in ("vless", "vmess", "ss", "trojan"):
            raise ValueError(f"Unsupported protocol: {proxy.protocol}")
        if not proxy.server:
            raise ValueError("Missing server")
        if not isinstance(proxy.port, int) or not 1 <= proxy.port <= 65535:
            raise ValueError("Invalid port")
        if proxy.protocol in ("vless", "vmess") and not proxy.uuid:
            raise ValueError("Missing user id")
        if proxy.protocol == "trojan" and not proxy.password:
            raise ValueError("Missing trojan password")
        if proxy.protocol == "ss" and (not proxy.method or proxy.password is None):
            raise ValueError("Missing shadowsocks credentials")
        network = (proxy.network or "tcp").lower()
        if network not in _SUPPORTED_NETWORKS:
            raise ValueError(f"Unsupported transport: {network}")

    @staticmethod
    def _tls_settings(proxy: ProxyConfig) -> dict:
        settings: Dict[str, Any] = {
            "serverName": proxy.sni or proxy.host or proxy.server,
            "fingerprint": proxy.fp or "chrome",
        }
        if proxy.alpn:
            alpn = [item.strip() for item in proxy.alpn.split(",") if item.strip()]
            if alpn:
                settings["alpn"] = alpn
        return settings

    @staticmethod
    def build_config(
        proxy: ProxyConfig,
        local_port: int = 10808,
        http_port: int = 10809,
    ) -> dict:
        XrayConfigBuilder._validate_proxy(proxy)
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
        network = (proxy.network or "tcp").strip().lower()
        stream_settings: Dict[str, Any] = {"network": network}
        security = (proxy.security or '').lower()

        if proxy.tls or security in ('tls', 'xtls', 'reality'):
            tls_settings = XrayConfigBuilder._tls_settings(proxy)

            if security == 'reality' and proxy.pbk:
                tls_settings["publicKey"] = proxy.pbk
                if proxy.sid:
                    tls_settings["shortId"] = proxy.sid
                tls_settings["spiderX"] = proxy.spider_x or proxy.path or "/"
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
                "serviceName": proxy.service_name or proxy.path or "",
                "multiMode": (proxy.mode or "").lower() in ("multi", "true", "1"),
            }
        elif network == 'httpupgrade':
            stream_settings["httpupgradeSettings"] = {
                "path": proxy.path or "/",
                "host": proxy.host or proxy.server,
            }
        elif network == 'xhttp':
            xhttp_settings: Dict[str, Any] = {
                "path": proxy.path or "/",
                "host": proxy.host or proxy.server,
            }
            if proxy.mode:
                xhttp_settings["mode"] = proxy.mode
            stream_settings["xhttpSettings"] = xhttp_settings
        elif network == 'kcp':
            kcp_settings: Dict[str, Any] = {
                "header": {"type": proxy.header_type or "none"}
            }
            if proxy.path:
                kcp_settings["seed"] = proxy.path
            stream_settings["kcpSettings"] = kcp_settings
        elif network in ('tcp', 'raw') and (proxy.header_type or '').lower() == 'http':
            settings_key = "rawSettings" if network == "raw" else "tcpSettings"
            stream_settings[settings_key] = {
                "header": {
                    "type": "http",
                    "request": {
                        "path": [proxy.path or "/"],
                        "headers": {"Host": [proxy.host or proxy.server]},
                    },
                }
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
                        "encryption": proxy.encryption or "none",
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
                        "security": proxy.vmess_security or "auto",
                    }],
                }],
            },
            "streamSettings": XrayConfigBuilder._stream_settings(proxy),
            "tag": "proxy",
        }

    @staticmethod
    def _build_ss_outbound(proxy: ProxyConfig) -> dict:
        outbound = {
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
        if proxy.tls or (proxy.security or "").lower() in ("tls", "xtls", "reality"):
            outbound["streamSettings"] = XrayConfigBuilder._stream_settings(proxy)
        return outbound

    @staticmethod
    def _build_trojan_outbound(proxy: ProxyConfig) -> dict:
        stream_settings = XrayConfigBuilder._stream_settings(proxy)
        if "security" not in stream_settings:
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
    score: float = field(default=0.0, compare=False)
    exit_ip_consistent: bool = field(default=False, compare=False)
    sites_passed: int = field(default=0, compare=False)
    sites_total: int = field(default=0, compare=False)
    mci_reachable: Optional[bool] = field(default=None, compare=False)
    reliability: float = field(default=0.0, compare=False)
    proxy_startup_ms: float = field(default=-1.0, compare=False)
    download_mbps: Optional[float] = field(default=None, compare=False)
    failure_reason: str = field(default="", compare=False)
    details: Dict[str, Any] = field(default_factory=dict, compare=False)


class XrayValidator:
    IP_ENDPOINTS = (
        "https://api.ipify.org",
        "https://checkip.amazonaws.com",
        "https://icanhazip.com",
    )
    SITE_ENDPOINTS = (
        "https://www.instagram.com/",
        "https://telegram.org/",
        "https://www.youtube.com/generate_204",
        "https://github.com/",
        "https://www.cloudflare.com/cdn-cgi/trace",
        "https://www.google.com/generate_204",
    )
    REQUIRED_SITE_ENDPOINT = "https://mci.ir/"
    DEFAULT_DOWNLOAD_URL = "https://speed.cloudflare.com/__down?bytes={bytes}"

    _PORTS_LOCK = threading.Lock()
    _RESERVED_PORTS: Set[int] = set()

    def __init__(self, xray_path: str = "xray", startup_delay: float = 0.25):
        if startup_delay < 0:
            raise ValueError("startup_delay must not be negative")
        self.xray_path = xray_path
        self.startup_delay = startup_delay
        self.timeout = _env_float("XRAY_TEST_TIMEOUT", 10.0, 0.1, 120.0)
        self.startup_timeout = _env_float("XRAY_STARTUP_TIMEOUT", 4.0, 0.1, 60.0)
        self.min_score = _env_float("XRAY_MIN_SCORE", 60.0, 0.0, 100.0)
        self.site_workers = _env_int("XRAY_SITE_WORKERS", 3, 1, 8)
        self.check_mci = _env_bool("XRAY_CHECK_MCI", True)
        self.require_mci = _env_bool("XRAY_REQUIRE_MCI", False)
        self.measure_download = _env_bool("XRAY_MEASURE_DOWNLOAD", False)
        self.download_bytes = _env_int(
            "XRAY_DOWNLOAD_BYTES", 262144, 1024, 4 * 1024 * 1024
        )
        self.download_url = os.environ.get(
            "XRAY_DOWNLOAD_URL", self.DEFAULT_DOWNLOAD_URL
        )
        self._cancel_event = threading.Event()
        self._active_lock = threading.Lock()
        self._active_processes: Set[subprocess.Popen] = set()

    def begin(self) -> None:
        self._cancel_event.clear()

    def close(self) -> None:
        self._cancel_event.set()
        with self._active_lock:
            processes = list(self._active_processes)
        for process in processes:
            self._stop_process(process)

    shutdown = close

    @property
    def cancelled(self) -> bool:
        return self._cancel_event.is_set()

    def test_config_with_xray(self, proxy: ProxyConfig) -> Tuple[bool, float]:
        result = self.test_config_e2e(proxy)
        return result.success, result.latency_ms

    def test_config_e2e(self, proxy: ProxyConfig) -> E2ETestResult:
        if self.cancelled:
            return E2ETestResult(False, failure_reason="cancelled")
        process = None
        config_path = None
        ports: Optional[Tuple[int, ...]] = None
        stderr_thread = None
        stderr_chunks: List[bytes] = []

        try:
            ports = self._allocate_ports(2)
            socks_port, http_port = ports
            config = XrayConfigBuilder.build_config(proxy, socks_port, http_port)

            with tempfile.NamedTemporaryFile(
                mode='w',
                suffix='.json',
                delete=False,
                encoding='utf-8',
            ) as handle:
                json.dump(config, handle)
                config_path = handle.name
            if os.name != 'nt':
                os.chmod(config_path, 0o600)

            popen_kwargs: Dict[str, Any] = {
                'stdout': subprocess.DEVNULL,
                'stderr': subprocess.PIPE,
                'env': self._sanitized_environment(),
            }
            if os.name == 'nt':
                creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
                if creationflags:
                    popen_kwargs['creationflags'] = creationflags
            else:
                popen_kwargs['start_new_session'] = True

            startup_start = time.perf_counter()
            process = subprocess.Popen(
                [self.xray_path, 'run', '-c', config_path],
                **popen_kwargs,
            )
            with self._active_lock:
                self._active_processes.add(process)
            stderr_thread = self._start_stderr_reader(process, stderr_chunks)

            if not self._wait_for_startup(process, (socks_port, http_port)):
                reason = "startup_failed"
                if process.poll() is not None:
                    reason = f"startup_exit_{process.returncode}"
                return E2ETestResult(False, failure_reason=reason)
            startup_ms = (time.perf_counter() - startup_start) * 1000

            egress = self._verify_proxy_egress(http_port, startup_ms=startup_ms)
            if not egress.success:
                return egress
            if self.cancelled:
                return E2ETestResult(False, failure_reason="cancelled")

            site_result = self._evaluate_site_access(http_port)
            if site_result.get("cancelled"):
                return E2ETestResult(False, failure_reason="cancelled")

            passed = int(site_result["general_passed"])
            total = int(site_result["general_total"])
            score = round(100.0 * passed / total, 1) if total else 100.0
            mci_reachable = site_result.get("mci_reachable")

            download_mbps = None
            if self.measure_download and not self.cancelled:
                download_mbps = self._measure_download_throughput(http_port)

            failure_reason = ""
            success = True
            if self.require_mci and mci_reachable is False:
                success = False
                failure_reason = "mci_unreachable"
            elif score < self.min_score:
                success = False
                failure_reason = "score_below_threshold"

            return E2ETestResult(
                success=success,
                latency_ms=egress.latency_ms,
                exit_ip=egress.exit_ip,
                score=score,
                exit_ip_consistent=egress.exit_ip_consistent,
                sites_passed=passed,
                sites_total=total,
                mci_reachable=mci_reachable,
                reliability=egress.reliability,
                proxy_startup_ms=startup_ms,
                download_mbps=download_mbps,
                failure_reason=failure_reason,
                details={
                    "site_results": site_result.get("site_results", {}),
                    "egress_details": egress.details,
                    "stderr_tail": self._safe_stderr_tail(stderr_chunks),
                },
            )
        except (OSError, ValueError, subprocess.SubprocessError):
            return E2ETestResult(False, failure_reason="validation_error")
        finally:
            if process is not None:
                with self._active_lock:
                    self._active_processes.discard(process)
                self._stop_process(process)
                if stderr_thread is not None:
                    stderr_thread.join(timeout=0.5)
                if process.stderr is not None:
                    try:
                        process.stderr.close()
                    except OSError:
                        pass
            if config_path:
                try:
                    os.unlink(config_path)
                except OSError:
                    pass
            if ports:
                self._release_ports(ports)

    @staticmethod
    def _sanitized_environment() -> Dict[str, str]:
        return {
            key: os.environ[key]
            for key in _SAFE_XRAY_ENV_KEYS
            if key in os.environ
        }

    @staticmethod
    def _start_stderr_reader(
        process: subprocess.Popen, chunks: List[bytes]
    ) -> threading.Thread:
        def reader() -> None:
            stream = process.stderr
            if stream is None:
                return
            read = getattr(stream, "read1", stream.read)
            try:
                while True:
                    data = read(4096)
                    if not data:
                        break
                    chunks.append(data)
                    if len(chunks) > 4:
                        del chunks[:-4]
            except (OSError, ValueError):
                pass

        thread = threading.Thread(
            target=reader, daemon=True, name="xray-stderr-reader"
        )
        thread.start()
        return thread

    @staticmethod
    def _safe_stderr_tail(chunks: List[bytes]) -> str:
        if not chunks:
            return ""
        text = b"".join(chunks[-4:]).decode("utf-8", errors="replace").strip()
        return text[-512:]

    @staticmethod
    def _stop_process(process: subprocess.Popen) -> None:
        with _PROCESS_STOP_LOCK:
            try:
                if process.poll() is not None:
                    try:
                        process.wait(timeout=0.1)
                    except subprocess.TimeoutExpired:
                        pass
                    return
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

    @classmethod
    def _find_free_ports(cls, count: int) -> Tuple[int, ...]:
        with cls._PORTS_LOCK:
            return cls._find_free_ports_locked(count)

    @classmethod
    def _find_free_ports_locked(cls, count: int) -> Tuple[int, ...]:
        for _attempt in range(50):
            sockets = []
            try:
                for _ in range(count):
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.bind(('127.0.0.1', 0))
                    sockets.append(sock)
                ports = tuple(sock.getsockname()[1] for sock in sockets)
                if len(set(ports)) != count:
                    continue
                if any(port in cls._RESERVED_PORTS for port in ports):
                    continue
                return ports
            finally:
                for sock in sockets:
                    sock.close()
        raise OSError("Unable to allocate distinct local ports")

    @classmethod
    def _allocate_ports(cls, count: int) -> Tuple[int, ...]:
        with cls._PORTS_LOCK:
            for _attempt in range(50):
                ports = cls._find_free_ports_locked(count)
                if not any(port in cls._RESERVED_PORTS for port in ports):
                    cls._RESERVED_PORTS.update(ports)
                    return ports
        raise OSError("Unable to reserve distinct local ports")

    @classmethod
    def _release_ports(cls, ports: Tuple[int, ...]) -> None:
        with cls._PORTS_LOCK:
            cls._RESERVED_PORTS.difference_update(ports)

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
            headers={"User-Agent": "v2ray-healthcheck/2.0"},
        )
        start = time.perf_counter()
        with opener.open(request, timeout=self.timeout) as response:
            body = response.read(128).decode("ascii").strip()
        observed_ip = str(ipaddress.ip_address(body))
        return observed_ip, (time.perf_counter() - start) * 1000

    def _verify_proxy_egress(
        self, proxy_port: int, startup_ms: float = -1.0
    ) -> E2ETestResult:
        observations: List[Tuple[str, float]] = []
        attempts = 0
        failures = 0
        for endpoint in self.IP_ENDPOINTS:
            for attempt in range(2):
                if self.cancelled:
                    return E2ETestResult(False, failure_reason="cancelled")
                attempts += 1
                try:
                    observed_ip, latency = self._fetch_ip_through_proxy(
                        proxy_port, endpoint
                    )
                    observations.append((observed_ip, latency))
                    break
                except (
                    http.client.HTTPException,
                    OSError,
                    ValueError,
                    UnicodeError,
                ):
                    failures += 1
                    if attempt == 0:
                        time.sleep(0.25)

        reliability = (
            len(observations) / attempts if attempts else 0.0
        )
        if len(observations) < 2:
            return E2ETestResult(
                False,
                reliability=reliability,
                proxy_startup_ms=startup_ms,
                failure_reason="egress_unreachable",
                details={"successful_endpoints": len(observations), "attempts": attempts},
            )
        exit_ips = {ip for ip, _ in observations}
        if len(exit_ips) != 1:
            return E2ETestResult(
                False,
                reliability=reliability,
                proxy_startup_ms=startup_ms,
                failure_reason="exit_ip_mismatch",
                details={"distinct_exit_ips": len(exit_ips), "attempts": attempts},
            )
        latencies = [latency for _, latency in observations]
        return E2ETestResult(
            True,
            statistics.median(latencies),
            next(iter(exit_ips)),
            exit_ip_consistent=True,
            reliability=reliability,
            proxy_startup_ms=startup_ms,
            details={"successful_endpoints": len(observations), "attempts": attempts},
        )

    def _verify_site_access(self, proxy_port: int) -> bool:
        if not self._site_is_reachable_through_proxy(
            proxy_port, self.REQUIRED_SITE_ENDPOINT
        ):
            return False

        for endpoint in self.SITE_ENDPOINTS:
            if not self._site_is_reachable_through_proxy(proxy_port, endpoint):
                return False
        return True

    def _evaluate_site_access(self, proxy_port: int) -> Dict[str, Any]:
        endpoints = list(self.SITE_ENDPOINTS)
        include_mci = self.check_mci
        all_endpoints = list(endpoints)
        if include_mci:
            all_endpoints.append(self.REQUIRED_SITE_ENDPOINT)

        def probe(endpoint: str) -> bool:
            if self.cancelled:
                return False
            return self._site_is_reachable_through_proxy(proxy_port, endpoint)

        results: Dict[str, bool] = {}
        workers = min(self.site_workers, max(1, len(all_endpoints)))
        if workers > 1:
            with ThreadPoolExecutor(
                max_workers=workers, thread_name_prefix="site-probe"
            ) as executor:
                futures = {
                    endpoint: executor.submit(probe, endpoint)
                    for endpoint in all_endpoints
                }
                for endpoint, future in futures.items():
                    try:
                        results[endpoint] = bool(future.result())
                    except Exception:  # noqa: BLE001 - optional probe failure
                        results[endpoint] = False
        else:
            for endpoint in all_endpoints:
                results[endpoint] = probe(endpoint)

        if self.cancelled:
            return {"cancelled": True}

        general_results = {endpoint: results.get(endpoint, False) for endpoint in endpoints}
        passed = sum(1 for ok in general_results.values() if ok)
        mci_reachable = (
            bool(results.get(self.REQUIRED_SITE_ENDPOINT, False))
            if include_mci
            else None
        )
        return {
            "general_passed": passed,
            "general_total": len(endpoints),
            "mci_reachable": mci_reachable,
            "site_results": general_results,
            "cancelled": False,
        }

    def _measure_download_throughput(self, proxy_port: int) -> Optional[float]:
        url = self.download_url.replace("{bytes}", str(self.download_bytes))
        if not url.lower().startswith("https://"):
            return None
        proxy_url = f"http://127.0.0.1:{proxy_port}"
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
        )
        request = urllib.request.Request(
            url, headers={"User-Agent": "v2ray-healthcheck/2.0"}
        )
        started = time.perf_counter()
        try:
            total = 0
            with opener.open(request, timeout=self.timeout) as response:
                while total < self.download_bytes:
                    chunk = response.read(
                        min(65536, self.download_bytes - total)
                    )
                    if not chunk:
                        break
                    total += len(chunk)
            elapsed = time.perf_counter() - started
            if total <= 0 or elapsed <= 0:
                return None
            return round((total * 8) / 1_000_000 / elapsed, 2)
        except (http.client.HTTPException, OSError, ValueError):
            return None

    def _site_is_reachable_through_proxy(
        self, proxy_port: int, endpoint: str
    ) -> bool:
        if self.cancelled:
            return False
        proxy_url = f"http://127.0.0.1:{proxy_port}"
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler(
                {"http": proxy_url, "https": proxy_url}
            )
        )
        request = urllib.request.Request(
            endpoint,
            headers={"User-Agent": "v2ray-healthcheck/2.0"},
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
        poll_interval = (
            min(0.05, max(0.01, self.startup_delay))
            if self.startup_delay
            else 0.01
        )
        while time.perf_counter() < deadline:
            if self.cancelled:
                return False
            if process.poll() is not None:
                return False
            if all(self._probe_local_port(port) for port in ports):
                return True
            time.sleep(poll_interval)
        return False

    @staticmethod
    def _probe_local_port(port: int) -> bool:
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.4):
                return True
        except OSError:
            return False
