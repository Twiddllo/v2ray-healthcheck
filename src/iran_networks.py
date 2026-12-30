#!/usr/bin/env python3

import bisect
import http.client
import ipaddress
import urllib.request
from ipaddress import IPv4Network, IPv6Network
from typing import Iterable, List, Union

IranNetwork = Union[IPv4Network, IPv6Network]
RIPE_DELEGATED_URL = (
    "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest"
)
_MAX_FEED_BYTES = 64 * 1024 * 1024


def parse_delegated_feed(content: str) -> List[IranNetwork]:
    v4: list[IPv4Network] = []
    v6: list[IPv6Network] = []
    for line in content.splitlines():
        fields = line.split("|")
        if (
            len(fields) < 7
            or fields[1] != "IR"
            or fields[2] not in ("ipv4", "ipv6")
            or fields[6] not in ("allocated", "assigned")
        ):
            continue

        try:
            if fields[2] == "ipv4":
                start = ipaddress.IPv4Address(fields[3])
                count = int(fields[4])
                if count <= 0 or int(start) + count - 1 > (1 << 32) - 1:
                    continue
                end = ipaddress.IPv4Address(int(start) + count - 1)
                v4.extend(ipaddress.summarize_address_range(start, end))
            else:
                v6.append(ipaddress.IPv6Network(f"{fields[3]}/{fields[4]}"))
        except (ValueError, TypeError):
            continue

    return list(ipaddress.collapse_addresses(v4)) + list(
        ipaddress.collapse_addresses(v6)
    )


class IranNetworkRegistry:
    def __init__(self, networks: Iterable[IranNetwork]):
        network_list = tuple(networks)
        v4 = [network for network in network_list if network.version == 4]
        v6 = [network for network in network_list if network.version == 6]
        self.networks = tuple(
            list(ipaddress.collapse_addresses(v4))
            + list(ipaddress.collapse_addresses(v6))
        )
        self._ranges: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
        for network in self.networks:
            self._ranges[network.version].append(
                (int(network.network_address), int(network.broadcast_address))
            )
        for version in (4, 6):
            self._ranges[version].sort()
        self._starts = {
            version: [start for start, _end in self._ranges[version]]
            for version in (4, 6)
        }

    @classmethod
    def from_official_feed(cls, timeout: float = 20.0) -> "IranNetworkRegistry":
        request = urllib.request.Request(
            RIPE_DELEGATED_URL,
            headers={"User-Agent": "v2ray-healthcheck/2.0"},
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(_MAX_FEED_BYTES + 1)
        if len(raw) > _MAX_FEED_BYTES:
            raise ValueError("RIPE delegated feed exceeded size limit")
        content = raw.decode("utf-8", errors="replace")
        networks = parse_delegated_feed(content)
        if not networks:
            raise ValueError("RIPE delegated feed contained no Iranian IP ranges")
        return cls(networks)

    def contains(self, address: str) -> bool:
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            return False
        version = parsed.version
        ranges = self._ranges.get(version)
        if not ranges:
            return False
        value = int(parsed)
        index = bisect.bisect_right(self._starts[version], value) - 1
        if index < 0:
            return False
        return value <= ranges[index][1]


def verify_iranian_origin(
    registry: IranNetworkRegistry,
    endpoints: Iterable[str],
    timeout: float = 8.0,
) -> bool:
    endpoint_list = tuple(endpoints)
    if not endpoint_list:
        return False
    observed = []
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for endpoint in endpoint_list:
        request = urllib.request.Request(
            endpoint,
            headers={"User-Agent": "v2ray-healthcheck/2.0"},
        )
        try:
            with opener.open(request, timeout=timeout) as response:
                address = ipaddress.ip_address(
                    response.read(128).decode("ascii").strip()
                )
        except (http.client.HTTPException, OSError, ValueError, UnicodeError):
            continue
        observed.append(str(address))

    required = 2 if len(endpoint_list) >= 2 else len(endpoint_list)
    if len(observed) < required:
        return False
    return len(set(observed)) == 1 and registry.contains(observed[0])
