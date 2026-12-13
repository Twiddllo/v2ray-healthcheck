#!/usr/bin/env python3

import queue
import socket
import threading
import time
from typing import List, Optional, Tuple, Union

_DNS_SLOTS = threading.BoundedSemaphore(64)
AddressInfo = Tuple[int, int, int, str, tuple]


def getaddrinfo_with_timeout(
    host: str,
    port: Optional[Union[int, str]],
    timeout: float,
    socket_type: int = socket.SOCK_STREAM,
) -> List[AddressInfo]:
    deadline = time.monotonic() + timeout
    if timeout <= 0 or not _DNS_SLOTS.acquire(timeout=timeout):
        return []

    result_queue = queue.Queue(maxsize=1)

    def lookup() -> None:
        try:
            result_queue.put(
                socket.getaddrinfo(host, port, type=socket_type)
            )
        except (OSError, TypeError):
            result_queue.put([])
        finally:
            _DNS_SLOTS.release()

    thread = threading.Thread(target=lookup, daemon=True)
    try:
        thread.start()
    except RuntimeError:
        _DNS_SLOTS.release()
        return []

    try:
        return result_queue.get(timeout=max(0, deadline - time.monotonic()))
    except queue.Empty:
        return []
