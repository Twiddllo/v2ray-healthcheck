#!/usr/bin/env python3
"""HTTP / HTTPS / SOCKS5 proxy health checker.

Fetches fresh proxy lists from EDT-Pages/Proxy-List, verifies each entry with
real HTTPS requests through the proxy and writes the working entries per
protocol to ``proxies/socks5.json``, ``proxies/http.json`` and
``proxies/https.json``.

- SOCKS5 uses ``socks5h://`` so DNS happens on the proxy side.
- HTTP uses the standard HTTP CONNECT proxy scheme.
- HTTPS proxies are contacted over TLS (their certificates are frequently
  self-signed / not matching the IP, so proxy TLS verification is relaxed),
  while the inner HTTPS request is always verified strictly.
- Only a few fastest working proxies per country are kept so the output
  covers as many countries as possible.
"""

import ipaddress
import json
import os
import ssl
import tempfile
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests

from .dns import getaddrinfo_with_timeout, is_blocked_address

_RAW_BASE = "https://raw.githubusercontent.com/EDT-Pages/Proxy-List/main/data"
DEFAULT_SOURCES: Dict[str, Tuple[str, str]] = {
    "socks5": (f"{_RAW_BASE}/socks5.json", "proxies/socks5.json"),
    "http": (f"{_RAW_BASE}/http.json", "proxies/http.json"),
    "https": (f"{_RAW_BASE}/https.json", "proxies/https.json"),
}
DEFAULT_INPUT_URL = DEFAULT_SOURCES["socks5"][0]
DEFAULT_OUTPUT_FILE = DEFAULT_SOURCES["socks5"][1]

IP_ECHO_URL = "https://api.ipify.org"
CONNECTIVITY_URL = "https://www.gstatic.com/generate_204"
DEFAULT_TIMEOUT = 10.0
DEFAULT_MAX_WORKERS = 50
DEFAULT_RETRIES = 1
DEFAULT_MAX_PER_COUNTRY = 3

_ALLOWED_SCHEMES = frozenset(("socks5", "socks5h", "http", "https"))


def _log(message: str = "") -> None:
    print(message, flush=True)


def parse_proxy(proxy_url: str) -> Optional[Tuple[str, int]]:
    """Extract ``(host, port)`` from a proxy URL (socks5/http/https)."""
    if not proxy_url or not isinstance(proxy_url, str):
        return None
    value = proxy_url.strip()
    if "://" in value:
        scheme, _, remainder = value.partition("://")
        if scheme.lower() not in _ALLOWED_SCHEMES:
            return None
        value = remainder
    # Strip any path/query/credentials remnants.
    value = value.split("/", 1)[0]
    if "@" in value:
        value = value.rsplit("@", 1)[1]
    if value.startswith("["):
        # IPv6 literal: [2001:db8::1]:1080
        host, _, rest = value[1:].partition("]")
        if not rest.startswith(":"):
            return None
        port_text = rest[1:]
    else:
        host, sep, port_text = value.rpartition(":")
        if not sep:
            return None
    host = host.strip()
    try:
        port = int(port_text)
    except (TypeError, ValueError):
        return None
    if not host or any(ch.isspace() or ord(ch) < 32 for ch in host):
        return None
    if not (0 < port < 65536):
        return None
    return host, port


def format_host_port(host: str, port: int) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def is_blocked_host(host: str) -> bool:
    """Return True for private, loopback or reserved IP literals."""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return is_blocked_address(host)


def _resolve_and_validate_host(host: str, timeout: float) -> bool:
    """Validate a hostname, resolving it and rejecting non-public targets."""
    try:
        ipaddress.ip_address(host)
        return not is_blocked_address(host)
    except ValueError:
        pass

    results = getaddrinfo_with_timeout(host, None, timeout)
    if not results:
        return False
    for result in results:
        address = result[4][0]
        if is_blocked_address(address):
            return False
    return True


def is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except (ValueError, AttributeError):
        return False


def https_proxy_get(
    proxy_host: str, proxy_port: int, target_url: str, timeout: float
) -> Tuple[int, str]:
    """GET ``target_url`` through an HTTPS (TLS) proxy using urllib3 v2.

    Proxy certificate verification is disabled because public HTTPS proxies
    almost always present certificates that do not match their IP. The
    inner connection to ``target_url`` keeps full certificate + hostname
    verification.
    """
    import urllib3

    proxy_ctx = ssl.create_default_context()
    proxy_ctx.check_hostname = False
    proxy_ctx.verify_mode = ssl.CERT_NONE

    proxy_url = f"https://{format_host_port(proxy_host, proxy_port)}"
    manager = urllib3.ProxyManager(
        proxy_url,
        proxy_ssl_context=proxy_ctx,
        cert_reqs="CERT_REQUIRED",
        timeout=urllib3.Timeout(connect=timeout, read=timeout),
        retries=False,
    )
    try:
        response = manager.request(
            "GET",
            target_url,
            timeout=urllib3.Timeout(connect=timeout, read=timeout),
            retries=False,
            redirect=False,
            preload_content=True,
        )
        raw = response.data
        text = (
            raw.decode("utf-8", errors="replace")
            if isinstance(raw, (bytes, bytearray))
            else str(raw or "")
        )
        return int(response.status), text
    finally:
        manager.clear()


class ProxyChecker:
    def __init__(
        self,
        sources: Optional[Dict[str, Tuple[str, str]]] = None,
        timeout: float = DEFAULT_TIMEOUT,
        max_workers: int = DEFAULT_MAX_WORKERS,
        retries: int = DEFAULT_RETRIES,
        max_per_country: int = DEFAULT_MAX_PER_COUNTRY,
        session: Optional[requests.Session] = None,
        https_getter: Optional[
            Callable[[str, int, str, float], Tuple[int, str]]
        ] = None,
        input_url: Optional[str] = None,
        output_file: Optional[str] = None,
    ):
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if max_workers < 1:
            raise ValueError("max_workers must be at least 1")
        if retries < 0:
            raise ValueError("retries must not be negative")
        self.sources = dict(sources or DEFAULT_SOURCES)
        # Backwards-compatible single-source overrides.
        if input_url is not None or output_file is not None:
            url = input_url or self.sources["socks5"][0]
            out = output_file or self.sources["socks5"][1]
            self.sources["socks5"] = (url, out)
        self.timeout = timeout
        self.max_workers = max_workers
        self.retries = retries
        self.max_per_country = max(1, max_per_country)
        self._custom_session = session is not None
        self.session = session or requests.Session()
        self._thread_local = threading.local()
        self._thread_sessions: List[requests.Session] = []
        self._thread_sessions_lock = threading.Lock()
        self.https_getter = https_getter or https_proxy_get

        self.runner_ip: Optional[str] = None
        self.tested = 0
        self.passed = 0
        self.tested_by_kind: Dict[str, int] = {}
        self.passed_by_kind: Dict[str, int] = {}
        self.working_by_kind: Dict[str, List[Dict[str, Any]]] = {}
        self.selected_by_kind: Dict[str, List[Dict[str, Any]]] = {}

    # -- fetching ---------------------------------------------------------
    def fetch_items(self, url: str) -> Optional[List[Dict[str, Any]]]:
        try:
            response = self.session.get(url, timeout=self.timeout)
            response.raise_for_status()
            data = response.json()
        except (requests.RequestException, OSError, ValueError) as exc:
            _log(f"Failed to fetch input list {url}: {exc}")
            return None
        if not isinstance(data, list):
            _log(f"Input JSON from {url} is not a list")
            return None
        return [item for item in data if isinstance(item, dict)]

    def fetch_input(self) -> Optional[List[Dict[str, Any]]]:
        """Backwards-compatible fetch of the SOCKS5 source."""
        return self.fetch_items(self.sources["socks5"][0])

    def fetch_runner_ip(self) -> Optional[str]:
        try:
            response = self.session.get(IP_ECHO_URL, timeout=self.timeout)
            response.raise_for_status()
            candidate = response.text.strip()
        except (requests.RequestException, OSError) as exc:
            _log(f"Failed to determine runner IP: {exc}")
            return None
        if is_valid_ip(candidate):
            return candidate
        _log(f"Runner IP response was not a valid IP: {candidate!r}")
        return None

    # -- checking ---------------------------------------------------------
    def build_candidates(
        self, items: List[Dict[str, Any]]
    ) -> List[Tuple[Dict[str, Any], str, int]]:
        seen = set()
        candidates: List[Tuple[Dict[str, Any], str, int]] = []
        for item in items:
            parsed = parse_proxy(item.get("proxy", ""))
            if parsed is None:
                continue
            host, port = parsed
            if not _resolve_and_validate_host(
                host, min(self.timeout, 3.0)
            ):
                continue
            key = (host.casefold(), port)
            if key in seen:
                continue
            seen.add(key)
            candidates.append((item, host, port))
        return candidates

    def _proxy_url_for(self, kind: str, host: str, port: int) -> str:
        scheme = "socks5h" if kind == "socks5" else kind
        return f"{scheme}://{format_host_port(host, port)}"

    def _worker_session(self) -> requests.Session:
        if self._custom_session:
            return self.session
        session = getattr(self._thread_local, "session", None)
        if session is None:
            session = requests.Session()
            self._thread_local.session = session
            with self._thread_sessions_lock:
                self._thread_sessions.append(session)
        return session

    def _close_worker_sessions(self) -> None:
        if self._custom_session:
            return
        with self._thread_sessions_lock:
            sessions = list(self._thread_sessions)
            self._thread_sessions.clear()
        for session in sessions:
            try:
                session.close()
            except Exception:  # noqa: BLE001 - best effort cleanup
                pass

    def close(self) -> None:
        self._close_worker_sessions()
        if not self._custom_session:
            try:
                self.session.close()
            except Exception:  # noqa: BLE001 - best effort cleanup
                pass

    def _get_via_requests(
        self, proxy_url: str, target_url: str
    ) -> Tuple[int, str]:
        proxies = {"http": proxy_url, "https": proxy_url}
        response = self._worker_session().get(
            target_url,
            proxies=proxies,
            timeout=self.timeout,
            verify=True,
        )
        return int(response.status_code), response.text

    def check_one(
        self, item: Dict[str, Any], host: str, port: int, kind: str = "socks5"
    ) -> Optional[Dict[str, Any]]:
        proxy_url = self._proxy_url_for(kind, host, port)

        for attempt in range(self.retries + 1):
            started = time.perf_counter()
            try:
                if kind == "https":
                    status, text = self.https_getter(
                        host, port, IP_ECHO_URL, self.timeout
                    )
                else:
                    status, text = self._get_via_requests(proxy_url, IP_ECHO_URL)
                if status != 200:
                    raise requests.RequestException(f"ipify status {status}")
                exit_ip = text.strip()
                if not is_valid_ip(exit_ip) or exit_ip == self.runner_ip:
                    raise requests.RequestException(
                        f"invalid or identical exit IP {exit_ip!r}"
                    )

                if kind == "https":
                    probe_status, _ = self.https_getter(
                        host, port, CONNECTIVITY_URL, self.timeout
                    )
                else:
                    probe_status, _ = self._get_via_requests(
                        proxy_url, CONNECTIVITY_URL
                    )
                if probe_status != 204:
                    raise requests.RequestException(
                        f"generate_204 status {probe_status}"
                    )
            except Exception:
                if attempt < self.retries:
                    continue
                return None

            latency_ms = round((time.perf_counter() - started) * 1000, 1)
            result = dict(item)
            result["latency_ms"] = latency_ms
            result["checked_at"] = datetime.now(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
            return result
        return None

    # -- output -----------------------------------------------------------
    @staticmethod
    def select_for_countries(
        results: List[Dict[str, Any]], max_per_country: int
    ) -> Tuple[List[Dict[str, Any]], int]:
        """Keep the fastest ``max_per_country`` proxies for each country."""
        buckets: Dict[str, List[Dict[str, Any]]] = {}
        ordered = sorted(
            results,
            key=lambda entry: (
                entry["latency_ms"],
                str(entry.get("proxy", "")),
                str(entry.get("id", "")),
            ),
        )
        for result in ordered:
            country = str(result.get("country") or "ZZ").strip().upper() or "ZZ"
            bucket = buckets.setdefault(country, [])
            if len(bucket) < max_per_country:
                bucket.append(result)
        selected = [result for bucket in buckets.values() for result in bucket]
        selected.sort(
            key=lambda entry: (
                entry["latency_ms"],
                str(entry.get("proxy", "")),
                str(entry.get("id", "")),
            )
        )
        return selected, len(buckets)

    @staticmethod
    def _atomic_write(path: str, content: str) -> None:
        directory = os.path.dirname(os.path.abspath(path))
        os.makedirs(directory, exist_ok=True)
        temp_path = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=directory, delete=False
            ) as handle:
                temp_path = handle.name
                handle.write(content)
            os.replace(temp_path, path)
        finally:
            if temp_path and os.path.exists(temp_path):
                os.unlink(temp_path)

    def save(self, path: str, results: List[Dict[str, Any]]) -> None:
        payload = json.dumps(results, ensure_ascii=False, indent=2)
        self._atomic_write(path, payload + "\n")

    # -- orchestration ----------------------------------------------------
    def run(self) -> int:
        _log("=" * 60)
        _log("Proxy Health Checker (socks5 / http / https)")
        _log("=" * 60)

        self.runner_ip = self.fetch_runner_ip()
        if self.runner_ip is None:
            _log("Runner IP unavailable; keeping previous outputs and failing")
            return 1
        _log(f"Runner IP: {self.runner_ip}")

        all_candidates: List[Tuple[str, Dict[str, Any], str, int]] = []
        fetch_failed = set()
        for kind, (url, _output) in self.sources.items():
            items = self.fetch_items(url)
            if items is None:
                fetch_failed.add(kind)
                continue
            candidates = self.build_candidates(items)
            self.tested_by_kind[kind] = len(candidates)
            _log(f"{kind}: {len(items)} items -> {len(candidates)} candidates")
            all_candidates.extend(
                (kind, item, host, port) for item, host, port in candidates
            )

        self.tested = len(all_candidates)
        _log(
            f"Testing {self.tested} proxies total with {self.max_workers} workers..."
        )

        self.working_by_kind = {kind: [] for kind in self.sources}
        if all_candidates:
            iterator = iter(all_candidates)
            futures: Dict[Any, str] = {}
            try:
                with ThreadPoolExecutor(
                    max_workers=self.max_workers, thread_name_prefix="proxy-check"
                ) as executor:
                    def fill_queue() -> None:
                        while len(futures) < self.max_workers * 2:
                            try:
                                kind, item, host, port = next(iterator)
                            except StopIteration:
                                return
                            futures[
                                executor.submit(
                                    self.check_one, item, host, port, kind
                                )
                            ] = kind

                    fill_queue()
                    while futures:
                        completed, _ = wait(
                            futures, timeout=0.5, return_when=FIRST_COMPLETED
                        )
                        for future in completed:
                            kind = futures.pop(future)
                            try:
                                result = future.result()
                            except Exception:  # noqa: BLE001 - isolate proxy failures
                                result = None
                            if result is not None:
                                self.working_by_kind[kind].append(result)
                        fill_queue()
            finally:
                self._close_worker_sessions()

        failed = set(fetch_failed)
        self.passed = 0
        self.selected_by_kind = {}
        for kind, (_url, output) in self.sources.items():
            results = self.working_by_kind.get(kind, [])
            self.passed_by_kind[kind] = len(results)
            self.passed += len(results)
            if kind in fetch_failed:
                _log(
                    f"{kind}: input unavailable; keeping previous {output} and failing"
                )
                failed.add(kind)
                continue
            if not results:
                _log(
                    f"{kind}: zero proxies passed; keeping previous {output} and failing"
                )
                failed.add(kind)
                continue
            selected, countries = self.select_for_countries(
                results, self.max_per_country
            )
            self.selected_by_kind[kind] = selected
            self.save(output, selected)
            _log(
                f"{kind}: tested {self.tested_by_kind.get(kind, 0)} | "
                f"passed {len(results)} | countries {countries} | "
                f"wrote {len(selected)} -> {output}"
            )

        _log(f"Total tested: {self.tested} | Total passed: {self.passed}")
        if failed:
            _log(f"Run failed for: {', '.join(sorted(failed))}")
            return 1
        return 0


# Backwards-compatible alias for callers/tests using the old name.
Socks5Checker = ProxyChecker


def _env_number(
    names: Tuple[str, ...],
    default: float,
    cast: Callable[[str], float],
    minimum: float,
    maximum: float,
) -> float:
    for name in names:
        raw = os.environ.get(name, "").strip()
        if not raw:
            continue
        try:
            value = cast(raw)
        except ValueError:
            return default
        if minimum <= value <= maximum:
            return value
        return default
    return default


def main() -> None:
    checker = ProxyChecker(
        timeout=float(
            _env_number(
                ("PROXY_TIMEOUT", "SOCKS5_TIMEOUT"),
                DEFAULT_TIMEOUT,
                float,
                0.1,
                120.0,
            )
        ),
        max_workers=int(
            _env_number(
                ("PROXY_MAX_WORKERS", "SOCKS5_MAX_WORKERS"),
                DEFAULT_MAX_WORKERS,
                int,
                1,
                256,
            )
        ),
        retries=int(
            _env_number(
                ("PROXY_RETRIES", "SOCKS5_RETRIES"),
                DEFAULT_RETRIES,
                int,
                0,
                5,
            )
        ),
        max_per_country=int(
            _env_number(
                ("PROXY_MAX_PER_COUNTRY",),
                DEFAULT_MAX_PER_COUNTRY,
                int,
                1,
                100,
            )
        ),
    )
    try:
        raise SystemExit(checker.run())
    finally:
        checker.close()


if __name__ == "__main__":
    main()
