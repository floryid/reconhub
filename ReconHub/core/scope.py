from __future__ import annotations

import ipaddress
from urllib.parse import urlparse


def is_safe_active_target(target: str) -> bool:
    parsed = urlparse(target if "://" in target else f"https://{target}")
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    if host in {"localhost", "127.0.0.1", "::1"}:
        return True
    if host.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return bool(ip.is_private or ip.is_loopback)
