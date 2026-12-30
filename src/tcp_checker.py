#!/usr/bin/env python3

import socket
import ssl
import threading
import time
from typing import List, Tuple

from .dns import getaddrinfo_with_timeout, is_blocked_address
from .parser import ProxyConfig

_TLS_SECURITY = frozenset(('tls', 'xtls', 'reality'))
_TLS_CONTEXT_LOCK = threading.Lock()
_TLS_CONTEXT = None


def _get_tls_context() -> ssl.SSLContext:
    global _TLS_CONTEXT
    if _TLS_CONTEXT is None:
        with _TLS_CONTEXT_LOCK:
            if _TLS_CONTEXT is None:
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                _TLS_CONTEXT = context
    return _TLS_CONTEXT


class TCPPreChecker:
    def __init__(self, timeout: float = 5.0):
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self.timeout = timeout

    def test_config_tcp(self, proxy: ProxyConfig) -> Tuple[bool, str]:
        start_time = time.perf_counter()
        errors: List[str] = []

        try:
            targets = self._resolve_targets(proxy.server, proxy.port)
            if not targets:
                return False, "DNS resolution failed"

            allowed_targets = [
                (family, sockaddr)
                for family, sockaddr in targets
                if not is_blocked_address(sockaddr[0])
            ]
            if not allowed_targets:
                return False, "Blocked target address"

            for family, sockaddr in allowed_targets:
                sock = None
                try:
                    sock = socket.socket(family, socket.SOCK_STREAM)
                    sock.settimeout(self.timeout)
                    sock.connect(sockaddr)
                    if self._needs_tls(proxy):
                        success, message = self._tls_handshake(
                            sock, proxy, start_time
                        )
                        if success:
                            return True, message
                        errors.append(message)
                        continue
                    elapsed = (time.perf_counter() - start_time) * 1000
                    return True, f"TCP OK - {elapsed:.0f}ms"
                except socket.timeout:
                    errors.append("timeout")
                except OSError as exc:
                    errors.append(str(exc))
                finally:
                    if sock is not None:
                        try:
                            sock.close()
                        except OSError:
                            pass

            if any(err == "timeout" for err in errors):
                return False, "TCP timeout"
            if errors:
                return False, f"TCP failed: {errors[-1][:30]}"
            return False, "TCP failed"

        except (OSError, ValueError, UnicodeError) as exc:
            return False, str(exc)[:40]

    @staticmethod
    def _needs_tls(proxy: ProxyConfig) -> bool:
        security = (proxy.security or '').lower()
        if security == 'reality':
            return False
        if proxy.tls:
            return True
        return security in _TLS_SECURITY

    def _tls_handshake(
        self, sock: socket.socket, proxy: ProxyConfig, start_time: float
    ) -> Tuple[bool, str]:
        sni = proxy.sni or proxy.host or proxy.server
        try:
            with _get_tls_context().wrap_socket(sock, server_hostname=sni) as ssock:
                if not ssock.cipher():
                    return False, "SSL handshake failed"
                elapsed = (time.perf_counter() - start_time) * 1000
                return True, f"SSL OK - {elapsed:.0f}ms"
        except (OSError, ssl.SSLError, ValueError) as exc:
            return False, f"SSL error: {str(exc)[:30]}"

    def _resolve_targets(self, host: str, port: int) -> List[Tuple[int, tuple]]:
        results = getaddrinfo_with_timeout(host, port, self.timeout)

        targets: List[Tuple[int, Tuple[str, int]]] = []
        seen = set()
        for family, _, _, _, sockaddr in results:
            if family in (socket.AF_INET, socket.AF_INET6):
                key = (family, sockaddr)
                if key not in seen:
                    seen.add(key)
                    targets.append((family, sockaddr))
        return targets
