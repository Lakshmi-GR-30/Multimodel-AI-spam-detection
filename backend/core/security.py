from __future__ import annotations

import ipaddress
import socket
import threading
import time
from collections import defaultdict, deque
from typing import Callable, Deque, Dict, List, Optional
from urllib.parse import urlparse

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse

MAX_AUDIO_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MB
MAX_TEXT_LENGTH = 5000  # 5,000 characters
DEFAULT_RATE_LIMIT_PER_MINUTE = 20

BLOCKED_IP_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


class SSRFBlockedError(Exception):
    """Raised when a URL targets or resolves to a private, loopback, or link-local IP."""


def is_blocked_ip(ip_str: str) -> bool:
    """Return True if the given IPv4/IPv6 string is private, loopback, link-local, or reserved."""
    cleaned = ip_str.strip("[]").split("%")[0]
    ip_obj = ipaddress.ip_address(cleaned)
    if any(ip_obj in net for net in BLOCKED_IP_NETWORKS):
        return True
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
    )


def default_dns_resolver(hostname: str) -> List[str]:
    infos = socket.getaddrinfo(hostname, None)
    return [info[4][0] for info in infos if info and info[4]]


def assert_safe_public_url(
    url: str,
    dns_resolver: Optional[Callable[[str], List[str]]] = None,
) -> None:
    """
    Verify URL uses HTTP(S) and neither its literal host nor DNS-resolved IP
    falls inside private, loopback, link-local, or reserved ranges.
    """
    parsed = urlparse(url)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise SSRFBlockedError(f"Blocked non-HTTP scheme '{parsed.scheme}'.")

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise SSRFBlockedError("Blocked URL with empty hostname.")

    if hostname in {"localhost", "localhost.localdomain"} or hostname.endswith((".local", ".internal")):
        raise SSRFBlockedError(f"Blocked internal/local hostname '{hostname}'.")

    parsed_ip = None
    try:
        parsed_ip = ipaddress.ip_address(hostname.strip("[]").split("%")[0])
    except ValueError:
        parsed_ip = None

    if parsed_ip is not None:
        if is_blocked_ip(hostname):
            raise SSRFBlockedError(f"Blocked private/loopback/link-local IP address '{hostname}'.")
        return

    resolver = dns_resolver or default_dns_resolver
    try:
        resolved_ips = resolver(hostname)
    except OSError:
        return

    for ip_addr in resolved_ips:
        try:
            blocked = is_blocked_ip(ip_addr)
        except ValueError:
            continue
        if blocked:
            raise SSRFBlockedError(
                f"Blocked hostname '{hostname}' resolving to restricted IP '{ip_addr}'."
            )


def validate_text_payload(text: Optional[str], max_length: int = MAX_TEXT_LENGTH) -> str:
    """Enforce maximum text payload length (5,000 characters)."""
    cleaned = (text or "").strip()
    if len(cleaned) > max_length:
        raise HTTPException(
            status_code=422,
            detail=f"Text input exceeds maximum allowed length of {max_length} characters.",
        )
    return cleaned


def validate_audio_size(file_bytes: bytes, max_bytes: int = MAX_AUDIO_UPLOAD_BYTES) -> None:
    """Enforce maximum audio upload size (25 MB)."""
    if len(file_bytes) > max_bytes:
        limit_mb = max_bytes // (1024 * 1024)
        raise HTTPException(
            status_code=413,
            detail=f"Audio file exceeds maximum allowed size of {limit_mb} MB.",
        )


class SlidingWindowRateLimiter:
    """Lightweight thread-safe in-memory sliding-window rate limiter per client IP."""

    def __init__(self, max_requests: int = DEFAULT_RATE_LIMIT_PER_MINUTE, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, client_key: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._buckets[client_key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - bucket[0])) + 1)
                return False, retry_after
            bucket.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


_ANALYZE_RATE_LIMITER = SlidingWindowRateLimiter(
    max_requests=DEFAULT_RATE_LIMIT_PER_MINUTE,
    window_seconds=60,
)


def get_analyze_rate_limiter() -> SlidingWindowRateLimiter:
    return _ANALYZE_RATE_LIMITER


def extract_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


async def rate_limit_analyze_middleware(request: Request, call_next):
    """Rate limit POST /api/v1/analyze and POST /api/analyze requests per IP."""
    if request.method == "POST" and request.url.path in {"/api/v1/analyze", "/api/analyze"}:
        client_ip = extract_client_ip(request)
        allowed, retry_after = get_analyze_rate_limiter().allow(client_ip)
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={"detail": f"Rate limit exceeded ({get_analyze_rate_limiter().max_requests} requests/minute)."},
                headers={"Retry-After": str(retry_after)},
            )
    return await call_next(request)
