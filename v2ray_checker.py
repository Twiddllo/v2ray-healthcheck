import http.client
import ipaddress
import os
import random
import re
import tempfile
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import replace
from typing import Callable, List, Optional, Tuple, TypeVar

from src.config_sources import ALLOWED_PORTS, ConfigSourceManager
from src.iran_networks import IranNetworkRegistry, verify_iranian_origin
from src.naming import GeoLocator, format_config_name, resolve_server_ip, rewrite_config_name
from src.parser import ProxyConfig
from src.tcp_checker import TCPPreChecker
from src.xray_validator import XrayValidator

T = TypeVar("T")


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, '').strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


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
        self.max_workers = max_workers or _env_int('V2RAY_TCP_WORKERS', min(128, max(16, cpu * 8)))
        self.xray_workers = xray_workers or _env_int('V2RAY_XRAY_WORKERS', min(8, max(2, cpu)))
        self.max_configs = max_configs if max_configs is not None else _env_int('V2RAY_MAX_CONFIGS', 0)

        self.deadline_seconds = _env_int('V2RAY_DEADLINE_SECONDS', 0)
        self.started_at = time.monotonic()

        self.source_manager = ConfigSourceManager(max_configs=self.max_configs)
        self.tcp_checker = TCPPreChecker(timeout=_env_int('V2RAY_TCP_TIMEOUT', 5))
        self.xray_validator = XrayValidator(
            xray_path=os.environ.get('XRAY_PATH', 'xray'),
            startup_delay=float(os.environ.get('XRAY_STARTUP_DELAY', '0.25')),
        )
        self.geolocator = GeoLocator()

        self.working_configs: List[Tuple[ProxyConfig, float, str, str]] = []
        self.tcp_passed_configs: List[ProxyConfig] = []
        self.iran_registry: Optional[IranNetworkRegistry] = None
        self.iran_origin_verified = False
        self.total_fetched: int = 0
        self.phase1_seconds: float = 0.0
        self.phase2_seconds: float = 0.0
        self.stopped_early: bool = False

    def _deadline_reached(self) -> bool:
        if self.deadline_seconds <= 0:
            return False
        return (time.monotonic() - self.started_at) >= self.deadline_seconds

    def run(self) -> int:
        _log("=" * 60)
        _log("V2Ray Config Checker")
        _log("=" * 60)
        if self.deadline_seconds > 0:
            _log(f"Run budget: {self.deadline_seconds}s (results are committed even if stopped early)")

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
        if not configs:
            _log("No configs fetched from sources")
            self.total_fetched = 0
            self.save_results()
            return 1

        self.total_fetched = len(configs)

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
            _log("No configs passed TCP precheck")
            self.save_results()
            return 0

        if self._deadline_reached():
            _log("\nDeadline reached before xray phase - saving partial results")
            self.stopped_early = True
            self.save_results()
            return 0

        _log("\nPhase 2: Xray validation")
        _log("-" * 60)
        start_phase2 = time.time()
        self._run_xray_validation(self.tcp_passed_configs)
        elapsed_phase2 = time.time() - start_phase2
        self.phase2_seconds = elapsed_phase2

        self.working_configs.sort(key=lambda item: item[1])
        self.save_results()

        _log("\n" + "=" * 60)
        _log(f"Fetched: {len(configs)}")
        _log(f"TCP passed: {len(self.tcp_passed_configs)}")
        _log(f"Xray verified: {len(self.working_configs)}")
        _log(f"Phase 1: {elapsed_phase1:.1f}s | Phase 2: {elapsed_phase2:.1f}s")
        if self.stopped_early:
            _log(f"Stopped early at the {self.deadline_seconds}s budget - partial results saved")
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

    def has_working_configs(self) -> bool:
        return bool(self.working_configs)

    def _run_tcp_precheck(self, configs: List[ProxyConfig]) -> List[ProxyConfig]:
        return self._run_bounded(
            configs, self.max_workers, self._test_tcp, "TCP", 500
        )

    def _test_tcp(self, config: ProxyConfig) -> Optional[ProxyConfig]:
        success, _ = self.tcp_checker.test_config_tcp(config)
        return config if success else None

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
        iterator = iter(configs)
        futures = {}
        completed_count = 0
        stopped_early = False
        executor = ThreadPoolExecutor(max_workers=workers)

        def fill_queue() -> None:
            while len(futures) < workers * 2:
                try:
                    config = next(iterator)
                except StopIteration:
                    return
                futures[executor.submit(worker, config)] = config

        try:
            fill_queue()
            while futures:
                completed, _ = wait(
                    futures, timeout=0.25, return_when=FIRST_COMPLETED
                )
                if not completed:
                    if self._deadline_reached():
                        stopped_early = True
                        break
                    continue

                for future in completed:
                    futures.pop(future)
                    completed_count += 1
                    try:
                        result = future.result()
                        if result is not None:
                            results.append(result)
                    except Exception as exc:
                        _log(f"  {phase} worker failed ({type(exc).__name__})")

                if (
                    completed_count % progress_interval == 0
                    or completed_count == total
                ):
                    _log(
                        f"  {phase} progress: {completed_count}/{total} "
                        f"({len(results)} passed)"
                    )

                if completed_count < total and self._deadline_reached():
                    stopped_early = True
                    break
                fill_queue()
        finally:
            executor.shutdown(wait=not stopped_early, cancel_futures=stopped_early)

        if stopped_early:
            self.stopped_early = True
            _log(f"  Deadline reached - {phase} phase stopped early")
        return results

    def _test_xray(
        self, config: ProxyConfig
    ) -> Optional[Tuple[ProxyConfig, float, str, str]]:
        server_ip = resolve_server_ip(config.server)
        if not server_ip:
            return None

        try:
            result = self.xray_validator.test_config_e2e(
                replace(config, resolved_ip=server_ip)
            )
        except (OSError, ValueError):
            return None
        if not result.success or result.latency_ms <= 0 or not result.exit_ip:
            return None
        return config, result.latency_ms, server_ip, result.exit_ip

    def _deduplicate_working_configs(self) -> None:
        seen_ips = set()
        seen_domain_ids = set()
        unique_configs = []

        for item in sorted(self.working_configs, key=lambda result: result[1]):
            config, _, server_ip, _ = item
            ip_key = ipaddress.ip_address(server_ip).compressed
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
            config_id = ("uuid", config.uuid)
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
    raise SystemExit(bot.run())


if __name__ == "__main__":
    main()
