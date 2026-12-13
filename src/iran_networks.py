#!/usr/bin/env python3

import http.client
import ipaddress
import urllib.request
from ipaddress import IPv4Network, IPv6Network
from typing import Iterable, List, Union

IranNetwork = Union[IPv4Network, IPv6Network]
RIPE_DELEGATED_URL = (
    "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest"
)


def parse_delegated_feed(content: str) -> List[IranNetwork]:
    networks = {4: [], 6: []}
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
                networks[4].extend(ipaddress.summarize_address_range(start, end))
            else:
                networks[6].append(ipaddress.IPv6Network(f"{fields[3]}/{fields[4]}"))
        except (ValueError, TypeError):
            continue

    return list(ipaddress.collapse_addresses(networks[4])) + list(
        ipaddress.collapse_addresses(networks[6])
    )


class IranNetworkRegistry:
    def __init__(self, networks: Iterable[IranNetwork]):
        self.networks = tuple(networks)

    @classmethod
    def from_official_feed(cls, timeout: float = 20.0) -> "IranNetworkRegistry":
        request = urllib.request.Request(
            RIPE_DELEGATED_URL,
            headers={"User-Agent": "v2ray-healthcheck/1.0"},
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:
            content = response.read().decode("utf-8", errors="replace")
        networks = parse_delegated_feed(content)
        if not networks:
            raise ValueError("RIPE delegated feed contained no Iranian IP ranges")
        return cls(networks)

    def contains(self, address: str) -> bool:
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            return False
        return any(
            parsed.version == network.version and parsed in network
            for network in self.networks
        )


def verify_iranian_origin(
    registry: IranNetworkRegistry,
    endpoints: Iterable[str],
    timeout: float = 8.0,
) -> bool:
    observed = []
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for endpoint in endpoints:
        request = urllib.request.Request(
            endpoint,
            headers={"User-Agent": "v2ray-healthcheck/1.0"},
        )
        try:
            with opener.open(request, timeout=timeout) as response:
                address = ipaddress.ip_address(
                    response.read(128).decode("ascii").strip()
                )
        except (http.client.HTTPException, OSError, ValueError, UnicodeError):
            return False
        observed.append(str(address))
    return bool(observed) and len(set(observed)) == 1 and registry.contains(observed[0])
