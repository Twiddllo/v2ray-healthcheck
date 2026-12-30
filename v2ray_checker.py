import http.client
import ipaddress
import os
import random
import re
import signal
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import replace
from typing import Callable, Dict, List, Optional, Tuple, TypeVar

from src.config_sources import ALLOWED_PORTS, ConfigSourceManager
from src.dns import is_blocked_address
from src.iran_networks import IranNetworkRegistry, verify_iranian_origin
from src.naming import GeoLocator, format_config_name, resolve_server_ip, rewrite_config_name
from src.parser import ProxyConfig
from src.tcp_checker import TCPPreChecker
from src.xray_validator import XrayValidator

T = TypeVar("T")


def _env_int(
    name: str,
    default: int,
    minimum: Optional[int] = None,
    maximum: Optional[int] = None,
) -> int:
    raw = os.environ.get(name, '').strip()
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


def _env_float(
    name: str,
    default: float,
    minimum: Optional[float] = None,
    maximum: Optional[float] = None,
) -> float:
    raw = os.environ.get(name, '').strip()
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


def _log(message: str = '') -> None:
    print(message, flush=True)


class ConfigCheckerBot:
    def __init__(
        self,
        output_file: str = "configs/result.txt",
        max_workers: Optional[int] = None,
        max_configs: Optional[int] = None,
        xray_workers: Optional[int] = None,
        iran_file: str = "configs/iran.txt",
        port_directory: str = "configs/split-by-port",
        security_directory: str = "configs/split-by-security",
    ):
        cpu = os.cpu_count() or 4
        self.output_file = output_file
        self.iran_file = iran_file
        self.port_directory = port_directory
        self.security_directory = security_directory
        self.max_workers = max_workers or _env_int(
            'V2RAY_TCP_WORKERS', min(128, max(16, cpu * 8)), 1, 512
        )
        self.xray_workers = xray_workers or _env_int(
            'V2RAY_XRAY_WORKERS', min(8, max(2, cpu)), 1, 64
        )
        self.max_configs = (
            max_configs
            if max_configs is not None
            else _env_int('V2RAY_MAX_CONFIGS', 0, 0, 10_000_000)
        )
        if self.max_workers < 1 or self.xray_workers < 1:
            raise ValueError("worker counts must be at least 1")

        self.deadline_seconds = _env_int(
            'V2RAY_DEADLINE_SECONDS', 0, 0, 7 * 24 * 3600
        )
        self.started_at = time.monotonic()
        self._stop_event = threading.Event()
        self._failure_lock = threading.Lock()
        self.failure_counts: Counter = Counter()

        self.source_manager = ConfigSourceManager(max_configs=self.max_configs)
        self.tcp_checker = TCPPreChecker(
            timeout=_env_float('V2RAY_TCP_TIMEOUT', 5.0, 0.1, 120.0)
        )
        self.xray_validator = XrayValidator(
            xray_path=os.environ.get('XRAY_PATH', 'xray'),
            startup_delay=_env_float('XRAY_STARTUP_DELAY', 0.25, 0.0, 10.0),
        )
        self.geolocator = GeoLocator(
            timeout=_env_float('V2RAY_GEO_TIMEOUT', 5.0, 0.1, 60.0)
        )

        self.working_configs: List[Tuple[ProxyConfig, float, str, str]] = []
        self.tcp_passed_configs: List[ProxyConfig] = []
        self.iran_registry: Optional[IranNetworkRegistry] = None
        self.iran_origin_verified = False
        self.total_fetched: int = 0
        self.phase1_seconds: float = 0.0
        self.phase2_seconds: float = 0.0
        self.stopped_early: bool = False
        self.source_stats: Dict[str, int] = {}

    def request_stop(self) -> None:
        self._stop_event.set()
        self.xray_validator.close()

    def _deadline_reached(self) -> bool:
        if self.deadline_seconds <= 0:
            return False
        return (time.monotonic() - self.started_at) >= self.deadline_seconds

    def _should_stop(self) -> bool:
        return self._stop_event.is_set() or self._deadline_reached()

    def _record_failure(self, category: str) -> None:
        with self._failure_lock:
            self.failure_counts[category] += 1

    def run(self) -> int:
        self.started_at = time.monotonic()
        self._stop_event.clear()
        self.failure_counts.clear()
        self.xray_validator.begin()
        self.stopped_early = False
        self.working_configs = []
        self.tcp_passed_configs = []

        _log("=" * 60)
        _log("V2Ray Config Checker")
        _log("=" * 60)
        if self.deadline_seconds > 0:
            _log(f"Run budget: {self.deadline_seconds}s (results are committed even if stopped early)")

        try:
            _log("\nPhase 0: Fetching remote configs...")
            _log("-" * 60)
            try:
                self.iran_registry = IranNetworkRegistry.from_official_feed()
                self.iran_origin_verified = verify_iranian_origin(
                    self.iran_registry, self.xray_validator.IP_ENDPOINTS
                )
            except (http.client.HTTPException, OSError, ValueError, UnicodeError):
                _log("Iran CIDR registry unavailable; iran.txt will contain no entries")

            if self.iran_origin_verified:
                _log("Test origin verified as Iranian using independent public-IP endpoints")
            else:
                _log(
                    "Test origin is not verified as Iranian; iran.txt will contain no entries"
                )

            configs = self.source_manager.get_configs_with_fallback()
            self.source_stats = dict(self.source_manager.last_stats)
            if not configs:
                _log("No configs fetched from sources; preserving existing outputs")
                self.total_fetched = 0
                return 1

            self.total_fetched = len(configs)
            if self.source_stats:
                _log(
                    "Source stats: "
                    f"unique={self.source_stats.get('unique', len(configs))} "
                    f"duplicates={self.source_stats.get('duplicates', 0)} "
                    f"port_filtered={self.source_stats.get('port_filtered', 0)} "
                    f"unsupported={self.source_stats.get('unsupported', 0)} "
                    f"malformed={self.source_stats.get('malformed', 0)}"
                )

            random.shuffle(configs)

            _log(f"\nTotal configs after deduplication and port filtering: {len(configs)}")

            _log("\nPhase 1: TCP precheck")
            _log("-" * 60)
            start_phase1 = time.time()
            self.tcp_passed_configs = self._run_tcp_precheck(configs)
            elapsed_phase1 = time.time() - start_phase1
            self.phase1_seconds = elapsed_phase1

            passed_pct = (len(self.tcp_passed_configs) / len(configs)) * 100
            _log(
                f"TCP complete: {len(self.tcp_passed_configs)}/{len(configs)} passed "
                f"({passed_pct:.1f}%) in {elapsed_phase1:.1f}s"
            )

            if not self.tcp_passed_configs:
                _log("No configs passed TCP precheck; preserving existing outputs")
                return 1

            if self._should_stop():
                _log("\nDeadline reached before xray phase - preserving existing outputs")
                self.stopped_early = True
                return 1

            _log("\nPhase 2: Xray validation")
            _log("-" * 60)
            start_phase2 = time.time()
            self._run_xray_validation(self.tcp_passed_configs)
            elapsed_phase2 = time.time() - start_phase2
            self.phase2_seconds = elapsed_phase2

            self.working_configs.sort(key=self._working_sort_key)
            if not self.working_configs:
                _log("No configs passed Xray validation; preserving existing outputs")
                return 1
            self.save_results()

            _log("\n" + "=" * 60)
            _log(f"Fetched: {len(configs)}")
            _log(f"TCP passed: {len(self.tcp_passed_configs)}")
            _log(f"Xray verified: {len(self.working_configs)}")
            _log(f"Phase 1: {elapsed_phase1:.1f}s | Phase 2: {elapsed_phase2:.1f}s")
            if self.stopped_early:
                _log(f"Stopped early at the {self.deadline_seconds}s budget - partial results saved")
            if self.failure_counts:
                summary = ", ".join(
                    f"{category}={count}"
                    for category, count in sorted(self.failure_counts.items())
                )
                _log(f"Failure categories: {summary}")
            _log(f"Results: {self.output_file}")
            _log("=" * 60)

            if self.working_configs:
                _log("\nTop 10:")
                for index, (config, latency, server_ip, _) in enumerate(
                    self.working_configs[:10], 1
                ):
                    _log(
                        f"  {index}. [{config.protocol.upper()}] {server_ip} "
                        f"- {latency:.0f}ms"
                    )

            return 0
        finally:
            self.xray_validator.close()

    def has_working_configs(self) -> bool:
        return bool(self.working_configs)

    def _run_tcp_precheck(self, configs: List[ProxyConfig]) -> List[ProxyConfig]:
        return self._run_bounded(
            configs, self.max_workers, self._test_tcp, "TCP", 500
        )

    @staticmethod
    def _classify_tcp_failure(message: str) -> str:
        lowered = message.lower()
        if "dns" in lowered:
            return "tcp_dns"
        if "timeout" in lowered:
            return "tcp_timeout"
        if "blocked" in lowered:
            return "tcp_blocked"
        if "ssl" in lowered:
            return "tcp_tls"
        return "tcp_failed"

    def _test_tcp(self, config: ProxyConfig) -> Optional[ProxyConfig]:
        success, message = self.tcp_checker.test_config_tcp(config)
        if not success:
            self._record_failure(self._classify_tcp_failure(message))
            return None
        return config

    def _run_xray_validation(self, configs: List[ProxyConfig]) -> None:
        self.working_configs.extend(
            self._run_bounded(
                configs, self.xray_workers, self._test_xray, "Xray", 100
            )
        )

    def _run_bounded(
        self,
        configs: List[ProxyConfig],
        workers: int,
        worker: Callable[[ProxyConfig], Optional[T]],
        phase: str,
        progress_interval: int,
    ) -> List[T]:
        total = len(configs)
        results: List[T] = []
        if total == 0:
            return results
        iterator = iter(configs)
        futures: Dict[Future[Optional[T]], ProxyConfig] = {}
        completed_count = 0
        stopped_early = False
        executor = ThreadPoolExecutor(
            max_workers=max(1, workers),
            thread_name_prefix=f"v2ray-{phase.lower()}",
        )

        def fill_queue() -> None:
            while len(futures) < max(1, workers) * 2:
                if self._should_stop():
                    return
                try:
                    config = next(iterator)
                except StopIteration:
                    return
                futures[executor.submit(worker, config)] = config

        try:
            fill_queue()
            while futures:
                if self._should_stop():
                    stopped_early = True
                    break
                completed, _ = wait(
                    futures, timeout=0.25, return_when=FIRST_COMPLETED
                )
                if not completed:
                    continue

                for future in completed:
                    futures.pop(future)
                    completed_count += 1
                    try:
                        result = future.result()
                        if result is not None:
                            results.append(result)
                    except Exception as exc:  # noqa: BLE001 - isolate worker failure
                        self._record_failure(f"{phase.lower()}_worker_error")
                        _log(f"  {phase} worker failed ({type(exc).__name__})")

                if (
                    completed_count % progress_interval == 0
                    or completed_count == total
                ):
                    _log(
                        f"  {phase} progress: {completed_count}/{total} "
                        f"({len(results)} passed)"
                    )

                if self._should_stop() and completed_count < total:
                    stopped_early = True
                    break
                fill_queue()
        finally:
            aborting = stopped_early or (
                self._should_stop() and completed_count < total
            )
            if aborting and phase.lower() == "xray":
                self.xray_validator.close()
            executor.shutdown(wait=True, cancel_futures=aborting)

        if stopped_early:
            self.stopped_early = True
            _log(f"  Deadline reached - {phase} phase stopped early")
        return results

    def _test_xray(
        self, config: ProxyConfig
    ) -> Optional[Tuple[ProxyConfig, float, str, str]]:
        server_ip = resolve_server_ip(config.server)
        if not server_ip:
            self._record_failure("xray_dns")
            return None
        if is_blocked_address(server_ip):
            self._record_failure("xray_blocked")
            return None

        try:
            result = self.xray_validator.test_config_e2e(
                replace(config, resolved_ip=server_ip)
            )
        except (OSError, ValueError):
            self._record_failure("xray_error")
            return None
        if not result.success or result.latency_ms <= 0 or not result.exit_ip:
            self._record_failure(
                f"xray_{result.failure_reason or 'validation_failed'}"
            )
            return None
        return config, result.latency_ms, server_ip, result.exit_ip

    @staticmethod
    def _working_sort_key(item: Tuple[ProxyConfig, float, str, str]):
        config, latency, server_ip, _exit_ip = item
        return (
            round(float(latency), 3),
            server_ip or "",
            config.protocol,
            config.server.casefold(),
            config.port,
            config.raw_config,
        )

    def _deduplicate_working_configs(self) -> None:
        seen_ips = set()
        seen_domain_ids = set()
        unique_configs = []

        for item in sorted(self.working_configs, key=self._working_sort_key):
            config, _, server_ip, _ = item
            try:
                ip_key = ipaddress.ip_address(server_ip).compressed
            except ValueError:
                continue
            domain_id = self._domain_config_id(config)
            if ip_key in seen_ips or (
                domain_id is not None and domain_id in seen_domain_ids
            ):
                continue
            seen_ips.add(ip_key)
            if domain_id is not None:
                seen_domain_ids.add(domain_id)
            unique_configs.append(item)

        self.working_configs = unique_configs

    @staticmethod
    def _domain_config_id(config: ProxyConfig):
        if config.uuid:
            config_id: Tuple[object, ...] = ("uuid", config.uuid)
        elif config.password:
            config_id = ("password", config.method or "", config.password)
        else:
            return None
        return config.server.rstrip(".").casefold(), config_id

    def save_results(self) -> None:
        self.working_configs = [
            item for item in self.working_configs if item[0].port in ALLOWED_PORTS
        ]
        self._deduplicate_working_configs()
        result_lines = [
            "# V2Ray Config Checker Results",
            f"# Generated: {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}",
            f"# Fetched configs: {self.total_fetched}",
            f"# TCP passed: {len(self.tcp_passed_configs)}",
            f"# Working configs: {len(self.working_configs)}",
            f"# Phase 1 (TCP): {self.phase1_seconds:.1f}s",
            f"# Phase 2 (Xray): {self.phase2_seconds:.1f}s",
        ]
        if os.environ.get("GITHUB_ACTIONS", "").lower() == "true":
            runner_environment = os.environ.get(
                "RUNNER_ENVIRONMENT", "unknown"
            ).lower()
            if runner_environment not in ("github-hosted", "self-hosted"):
                runner_environment = "unknown"
            result_lines.append(
                f"# Test environment: GitHub Actions ({runner_environment})"
            )
        else:
            result_lines.append("# Test environment: local runner")
        if self.iran_origin_verified:
            result_lines.append(
                "# Direct egress: Iranian allocation confirmed by three endpoints"
            )
        else:
            result_lines.append(
                "# Direct egress: not verified as an Iranian allocation"
            )
        if self.stopped_early:
            result_lines.append(
                f"# Partial run: stopped at the {self.deadline_seconds}s budget"
            )
        result_lines.extend(("#" + "=" * 50, ""))

        iran_lines = []
        seen_result_lines = set()
        seen_iran_lines = set()
        configs_by_port: dict[str, List[str]] = {}
        configs_by_security: dict[str, List[str]] = {}
        locations = self.geolocator.locate_many(
            server_ip for _, _, server_ip, _ in self.working_configs
        )
        unknown_locations = sum(
            country == "ZZ" for country, _ in locations.values()
        )
        if unknown_locations:
            _log(f"Geolocation unavailable for {unknown_locations} server IP(s)")

        for config, latency, server_ip, exit_ip in self.working_configs:
            country_code, _ = locations.get(server_ip, ("ZZ", "🏳️"))
            display_name = format_config_name(country_code, server_ip, latency)
            named_config = rewrite_config_name(
                config.raw_config, config.protocol, display_name
            )
            if named_config not in seen_result_lines:
                result_lines.append(named_config)
                seen_result_lines.add(named_config)
                configs_by_port.setdefault(str(config.port), []).append(named_config)
                security = (config.security or "none").strip().lower()
                security = (
                    security
                    if re.fullmatch(r"[a-z0-9_-]+", security)
                    else "other"
                )
                configs_by_security.setdefault(security, []).append(named_config)

            if (
                self.iran_origin_verified
                and self.iran_registry is not None
                and self.iran_registry.contains(exit_ip)
                and named_config not in seen_iran_lines
            ):
                iran_lines.append(named_config)
                seen_iran_lines.add(named_config)

        self._atomic_write(self.output_file, "\n".join(result_lines) + "\n")
        self._atomic_write(self.iran_file, "\n".join(iran_lines))
        self._write_grouped_results(
            self.port_directory,
            configs_by_port,
            lambda port: f"{port}.txt",
            r"\d+\.txt",
        )
        self._write_grouped_results(
            self.security_directory,
            configs_by_security,
            lambda security: f"{security}.txt",
            r"[a-z0-9_-]+\.txt",
        )

    def _write_grouped_results(
        self,
        directory: str,
        groups: dict[str, List[str]],
        filename_for: Callable[[str], str],
        generated_name_pattern: str,
    ) -> None:
        os.makedirs(directory, exist_ok=True)
        expected_names = {filename_for(key) for key in groups}
        for filename in os.listdir(directory):
            if (
                re.fullmatch(generated_name_pattern, filename)
                and filename not in expected_names
                and os.path.isfile(os.path.join(directory, filename))
            ):
                os.remove(os.path.join(directory, filename))
        for key, lines in groups.items():
            self._atomic_write(
                os.path.join(directory, filename_for(key)),
                "\n".join(lines) + "\n",
            )

    @staticmethod
    def _atomic_write(path: str, content: str) -> None:
        directory = os.path.dirname(os.path.abspath(path))
        os.makedirs(directory, exist_ok=True)
        temp_path = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=directory,
                delete=False,
            ) as handle:
                temp_path = handle.name
                handle.write(content)
            os.replace(temp_path, path)
        finally:
            if temp_path and os.path.exists(temp_path):
                os.unlink(temp_path)


def main() -> None:
    bot = ConfigCheckerBot()

    def _handle_stop(_signum, _frame) -> None:
        bot.request_stop()

    for signal_name in ("SIGTERM", "SIGINT"):
        signum = getattr(signal, signal_name, None)
        if signum is not None:
            try:
                signal.signal(signum, _handle_stop)
            except (ValueError, OSError):
                pass
    try:
        raise SystemExit(bot.run())
    finally:
        bot.xray_validator.close()


if __name__ == "__main__":
    main()
