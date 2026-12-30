#!/usr/bin/env python3

import base64
import binascii
import http.client
import ipaddress
import json
import re
import socket
import threading
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Iterable, Optional, Tuple

from .dns import getaddrinfo_with_timeout

_COUNTRY_CODES = re.compile(r"^[A-Z]{2}$")


def resolve_server_ip(host: str, timeout: float = 5.0) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass

    results = getaddrinfo_with_timeout(host, None, timeout)

    for family in (socket.AF_INET, socket.AF_INET6):
        for result in results:
            if result[0] == family:
                try:
                    return str(ipaddress.ip_address(result[4][0]))
                except ValueError:
                    continue
    return None


def country_flag(country_code: str) -> str:
    code = country_code.upper()
    if not _COUNTRY_CODES.fullmatch(code) or code == "ZZ":
        return "🏳️"
    return "".join(chr(ord(letter) + 127397) for letter in code)


class GeoLocator:
    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout
        self._cache: Dict[str, Tuple[str, str]] = {}
        self._detail_cache: Dict[str, Dict[str, str]] = {}
        self._lock = threading.Lock()

    def locate(self, address: str) -> Tuple[str, str]:
        details = self.locate_details(address)
        return details["country_code"], details["flag"]

    def locate_details(self, address: str) -> Dict[str, str]:
        try:
            normalized = str(ipaddress.ip_address(address))
        except ValueError:
            return self._unknown_details()

        with self._lock:
            cached = self._detail_cache.get(normalized)
            if cached:
                return dict(cached)

        details = self._lookup_details(normalized)

        with self._lock:
            existing = self._detail_cache.setdefault(normalized, details)
            self._cache.setdefault(
                normalized, (existing["country_code"], existing["flag"])
            )
            return dict(existing)

    @staticmethod
    def _unknown_details() -> Dict[str, str]:
        return {
            "country_code": "ZZ",
            "flag": country_flag("ZZ"),
            "asn": "",
            "organization": "",
        }

    def _lookup_details(self, address: str) -> Dict[str, str]:
        details = self._unknown_details()
        quoted = urllib.parse.quote(address, safe=":")
        request = urllib.request.Request(
            "https://ipwho.is/" + quoted,
            headers={"User-Agent": "v2ray-healthcheck/2.0"},
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = json.loads(response.read(65536).decode("utf-8"))
            if isinstance(payload, dict):
                code = str(payload.get("country_code", "")).upper()
                if payload.get("success") is True and _COUNTRY_CODES.fullmatch(code):
                    details = {
                        "country_code": code,
                        "flag": country_flag(code),
                        "asn": self._asn_value(payload),
                        "organization": str(
                            (payload.get("connection") or {}).get("org", "")
                            if isinstance(payload.get("connection"), dict)
                            else ""
                        )[:128],
                    }
                    return details
        except (
            http.client.HTTPException,
            OSError,
            ValueError,
            UnicodeError,
            urllib.error.URLError,
        ):
            pass

        fallback_request = urllib.request.Request(
            "https://ipapi.co/" + quoted + "/country/",
            headers={"User-Agent": "v2ray-healthcheck/2.0"},
        )
        try:
            with urllib.request.urlopen(
                fallback_request, timeout=self.timeout
            ) as response:
                code = response.read(32).decode("ascii", errors="ignore").strip().upper()
            if _COUNTRY_CODES.fullmatch(code):
                details = {
                    "country_code": code,
                    "flag": country_flag(code),
                    "asn": "",
                    "organization": "",
                }
        except (
            http.client.HTTPException,
            OSError,
            UnicodeError,
            urllib.error.URLError,
        ):
            pass
        return details

    @staticmethod
    def _asn_value(payload: dict) -> str:
        connection = payload.get("connection")
        if not isinstance(connection, dict):
            return ""
        asn = connection.get("asn")
        if asn is None:
            return ""
        return str(asn)[:64]

    def locate_many(
        self, addresses: Iterable[str], max_workers: int = 16
    ) -> Dict[str, Tuple[str, str]]:
        unique = tuple(dict.fromkeys(addresses))
        if not unique:
            return {}
        with ThreadPoolExecutor(max_workers=min(max_workers, len(unique))) as executor:
            results = executor.map(self.locate, unique)
            return dict(zip(unique, results))


def format_config_name(country_code: str, server_ip: str, latency_ms: float) -> str:
    country_code = country_code.upper()
    return (
        f"{country_flag(country_code)} {country_code} | {server_ip} | "
        f"{max(0, round(latency_ms))}ms"
    )


def rewrite_config_name(raw_config: str, protocol: str, name: str) -> str:
    if protocol == "vmess":
        prefix, payload = raw_config.split("://", 1)
        encoded, _, _ = payload.partition("#")
        try:
            decoded = base64.urlsafe_b64decode(
                encoded + "=" * (-len(encoded) % 4)
            ).decode("utf-8")
            data = json.loads(decoded)
            if not isinstance(data, dict):
                return raw_config
            data["ps"] = name
            updated = base64.b64encode(
                json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode(
                    "utf-8"
                )
            ).decode("ascii")
            return f"{prefix}://{updated}"
        except (ValueError, UnicodeError, json.JSONDecodeError, binascii.Error):
            return raw_config

    parts = urllib.parse.urlsplit(raw_config)
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, parts.query, name)
    )
