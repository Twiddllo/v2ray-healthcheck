#!/usr/bin/env python3

import base64
import binascii
import http.client
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Set

from .parser import ConfigParser, ProxyConfig

_CONFIG_LINE = re.compile(r'^(vless|vmess|ss|trojan)://', re.IGNORECASE)
_MAX_SOURCE_BYTES = 16 * 1024 * 1024
_MAX_SUBSCRIPTION_BYTES = 16 * 1024 * 1024

ALLOWED_PORTS = frozenset(
    {
        80, 81, 82, 83, 88, 443, 444,
        3000, 3001, 4000, 5000, 5001, 7000,
        8000, 8001, 8080, 8081, 8088, 8443, 8444, 8888,
        9000, 9090, 9443, 10000, 10443, 12443,
        14443, 18443, 20443,
    }
)


class ConfigSourceManager:
    SOURCES = [
        "https://raw.githubusercontent.com/barry-far/V2ray-Config/refs/heads/main/Splitted-By-Protocol/vless.txt",
        "https://raw.githubusercontent.com/barry-far/V2ray-Config/refs/heads/main/Splitted-By-Protocol/vmess.txt",
        "https://raw.githubusercontent.com/barry-far/V2ray-Config/refs/heads/main/Splitted-By-Protocol/ss.txt",
        "https://raw.githubusercontent.com/barry-far/V2ray-Config/refs/heads/main/Splitted-By-Protocol/trojan.txt",
        "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt",
        "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/refs/heads/main/fast/configs.txt",
    ]

    def __init__(self, timeout: float = 30.0, max_configs: int = 0):
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if max_configs < 0:
            raise ValueError("max_configs must not be negative")
        self.timeout = timeout
        self.max_configs = max_configs
        self.parser = ConfigParser()
        self.last_stats: Dict[str, int] = {}

    def get_configs_with_fallback(self) -> List[ProxyConfig]:
        configs = self.fetch_all_configs()
        if not configs:
            print("Warning: No configs fetched from any source")
        return configs

    def fetch_all_configs(self) -> List[ProxyConfig]:
        all_lines: List[str] = []
        source_results: List[tuple] = []

        with ThreadPoolExecutor(
            max_workers=min(4, max(1, len(self.SOURCES))),
            thread_name_prefix="source-fetch",
        ) as executor:
            futures = [
                executor.submit(self._fetch_source, source_url)
                for source_url in self.SOURCES
            ]
            for source_url, future in zip(self.SOURCES, futures):
                label = '/'.join(source_url.rstrip('/').split('/')[-2:])
                try:
                    lines = future.result()
                    source_results.append((label, lines, None))
                except Exception as exc:  # noqa: BLE001 - isolate source failures
                    source_results.append((label, [], exc))

        for label, lines, error in source_results:
            if error is not None:
                print(f"Fetching {label}... failed ({type(error).__name__})")
            elif lines:
                print(f"Fetching {label}... OK ({len(lines)} lines)")
                all_lines.extend(lines)
            else:
                print(f"Fetching {label}... empty")

        configs = self.deduplicate(all_lines)
        if self.max_configs > 0 and len(configs) > self.max_configs:
            print(f"Capping config list at {self.max_configs} (fetched {len(configs)})")
            configs = configs[: self.max_configs]
        return configs

    def _fetch_source(self, url: str) -> List[str]:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or not parsed.netloc:
            raise ValueError("Only HTTPS subscription sources are allowed")

        headers = {'User-Agent': 'v2ray-healthcheck/2.0'}
        request = urllib.request.Request(url, headers=headers)
        content = ""
        for attempt in range(2):
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    raw = response.read(_MAX_SOURCE_BYTES + 1)
                if len(raw) > _MAX_SOURCE_BYTES:
                    raise ValueError("Subscription source exceeded size limit")
                content = raw.decode('utf-8', errors='replace')
                break
            except (OSError, urllib.error.URLError, http.client.HTTPException):
                if attempt == 1:
                    raise
                time.sleep(0.5)

        return self._extract_config_lines(content)

    def _extract_config_lines(self, content: str) -> List[str]:
        stripped = content.strip()
        if not stripped:
            return []

        lines = [
            self._normalize_raw_line(line)
            for line in stripped.splitlines()
            if line.strip()
        ]
        matching = [line for line in lines if _CONFIG_LINE.match(line)]
        if matching:
            return matching

        decoded = self._try_decode_subscription(stripped)
        if decoded:
            return [
                self._normalize_raw_line(line)
                for line in decoded
                if _CONFIG_LINE.match(self._normalize_raw_line(line))
            ]

        return []

    @staticmethod
    def _try_decode_subscription(content: str) -> List[str]:
        candidates = [content]
        if '\n' in content:
            candidates.append(''.join(content.split()))

        for candidate in candidates:
            try:
                compact = re.sub(r'\s+', '', candidate)
                padding = (-len(compact)) % 4
                payload = compact + ('=' * padding if padding else '')
                decoded_bytes = base64.b64decode(payload, validate=True)
                if len(decoded_bytes) > _MAX_SUBSCRIPTION_BYTES:
                    continue
                decoded = decoded_bytes.decode('utf-8')
                decoded_lines = [
                    line.strip() for line in decoded.splitlines() if line.strip()
                ]
                if any(_CONFIG_LINE.match(line) for line in decoded_lines):
                    return decoded_lines
            except (ValueError, binascii.Error, UnicodeError):
                continue
        return []

    def deduplicate(self, lines: List[str]) -> List[ProxyConfig]:
        seen_keys: Set[str] = set()
        seen_raw: Set[str] = set()
        configs: List[ProxyConfig] = []
        stats = {
            "input_lines": len(lines),
            "duplicates": 0,
            "port_filtered": 0,
            "unsupported": 0,
            "malformed": 0,
            "unique": 0,
        }

        for line in lines:
            normalized_raw = self._normalize_raw_line(line)
            if not normalized_raw:
                continue
            if not _CONFIG_LINE.match(normalized_raw):
                stats["unsupported"] += 1
                continue

            if normalized_raw in seen_raw:
                stats["duplicates"] += 1
                continue

            config, reason = self.parser.parse_config_line_with_reason(normalized_raw)
            if not config:
                if reason.startswith("unsupported"):
                    stats["unsupported"] += 1
                else:
                    stats["malformed"] += 1
                continue
            if config.port not in ALLOWED_PORTS:
                stats["port_filtered"] += 1
                continue

            key = self._get_config_key(config)
            if key in seen_keys:
                stats["duplicates"] += 1
                continue

            seen_keys.add(key)
            seen_raw.add(normalized_raw)
            configs.append(config)

        stats["unique"] = len(configs)
        self.last_stats = stats
        return configs

    @staticmethod
    def _normalize_raw_line(line: str) -> str:
        cleaned = line.strip()
        if not cleaned:
            return ""
        return (
            cleaned.replace('\u200b', '')
            .replace('\ufeff', '')
            .replace('\u200c', '')
            .replace('\u200d', '')
        )

    @staticmethod
    def _normalized_server(server: str) -> str:
        return server.rstrip('.').casefold()

    @staticmethod
    def _get_config_key(config: ProxyConfig) -> str:
        server = ConfigSourceManager._normalized_server(config.server)
        if config.protocol == 'vless':
            return (
                f"vless:{config.uuid}:{server}:{config.port}:"
                f"{config.network}:{config.security}:{config.path}:{config.host}:"
                f"{config.sni}:{config.flow}:{config.pbk}:{config.sid}:{config.fp}:"
                f"{config.encryption}:{config.alpn}:{config.header_type}:"
                f"{config.service_name}:{config.mode}:{config.spider_x}"
            )
        if config.protocol == 'vmess':
            return (
                f"vmess:{config.uuid}:{server}:{config.port}:"
                f"{config.network}:{config.security}:{config.path}:{config.host}:"
                f"{config.sni}:{config.alter_id}:{config.header_type}:"
                f"{config.alpn}:{config.fp}:{config.vmess_security}:"
                f"{config.service_name}:{config.mode}"
            )
        if config.protocol == 'ss':
            return (
                f"ss:{config.method}:{config.password}:"
                f"{server}:{config.port}"
            )
        if config.protocol == 'trojan':
            return (
                f"trojan:{config.password}:{server}:{config.port}:"
                f"{config.network}:{config.security}:{config.path}:{config.host}:"
                f"{config.sni}:{config.flow}:{config.pbk}:{config.sid}:{config.fp}:"
                f"{config.alpn}:{config.header_type}:{config.service_name}:"
                f"{config.mode}:{config.spider_x}"
            )
        return config.raw_config.strip()
