from __future__ import annotations

import re
from typing import Callable, List, Optional
from urllib.parse import urlparse, urlunparse

import httpx
import tldextract
from pydantic import BaseModel, Field

from core.security import (
    BLOCKED_IP_NETWORKS,
    SSRFBlockedError,
    assert_safe_public_url,
    is_blocked_ip,
)

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "ow.ly",
    "goo.gl",
    "buff.ly",
    "tiny.cc",
    "rebrand.ly",
    "lnkd.in",
    "s.id",
    "v.gd",
    "short.io",
    "t2m.io",
}

_is_blocked_ip = is_blocked_ip


class RedirectTraceResult(BaseModel):
    original_url: str
    normalized_url: str
    final_url: str
    redirect_chain: List[str] = Field(default_factory=list)
    is_shortened: bool = False
    was_shortened: bool = False
    hop_count: int = 0
    status_codes: List[int] = Field(default_factory=list)
    ssrf_blocked: bool = False
    ssrf_reason: Optional[str] = None
    trace_error: Optional[str] = None


def normalize_defanged_url(raw_url: str) -> str:
    """
    Normalize malformed or defanged URLs (e.g., hxxp:// -> http://, [.] -> .)
    and ensure an HTTP/HTTPS scheme is present.
    """
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise ValueError("URL cannot be empty.")

    # Refang common defanging conventions
    cleaned = re.sub(r"^hxxps://", "https://", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"^hxxp://", "http://", cleaned, flags=re.IGNORECASE)
    cleaned = cleaned.replace("[:]", ":").replace("[/]", "/").replace("[at]", "@")
    cleaned = cleaned.replace("[.]", ".").replace("(.)", ".")

    if re.match(r"^(javascript|data|file|ftp|gopher):", cleaned, flags=re.IGNORECASE):
        raise ValueError(f"Unsupported or unsafe URL scheme in '{cleaned}'.")

    if not re.match(r"^https?://", cleaned, flags=re.IGNORECASE):
        cleaned = f"http://{cleaned}"

    parsed = urlparse(cleaned)
    if not parsed.hostname:
        raise ValueError(f"Invalid URL '{raw_url}': missing hostname.")
    return cleaned


class RedirectTracer:
    """
    Safely expands shortened URLs and traces HTTP redirects (301/302/307/308) up to `max_hops`
    using HEAD requests (with stream-only GET fallback on 405/501) and SSRF guards at every hop.
    """

    def __init__(
        self,
        timeout: float = 5.0,
        max_hops: int = 5,
        client_factory: Optional[Callable[[], httpx.AsyncClient]] = None,
        dns_resolver: Optional[Callable[[str], List[str]]] = None,
    ) -> None:
        self.timeout = timeout
        self.max_hops = max_hops
        self._client_factory = client_factory
        self._dns_resolver = dns_resolver

    def _build_client(self) -> httpx.AsyncClient:
        if self._client_factory is not None:
            return self._client_factory()
        return httpx.AsyncClient(
            follow_redirects=False,
            timeout=httpx.Timeout(self.timeout),
            headers={"User-Agent": "ScamGuardAI-LinkExpander/2.0"},
        )

    async def trace(self, raw_url: str) -> RedirectTraceResult:
        normalized = normalize_defanged_url(raw_url)
        ext = _TLD_EXTRACTOR(urlparse(normalized).hostname or "")
        reg_domain = (ext.top_domain_under_public_suffix or "").lower()
        known_shortener = reg_domain in SHORTENER_DOMAINS

        chain: List[str] = [normalized]
        status_codes: List[int] = []
        current_url = normalized
        ssrf_blocked = False
        ssrf_reason: Optional[str] = None
        trace_error: Optional[str] = None

        try:
            assert_safe_public_url(current_url, dns_resolver=self._dns_resolver)
        except SSRFBlockedError as exc:
            return RedirectTraceResult(
                original_url=raw_url.strip(),
                normalized_url=normalized,
                final_url=normalized,
                redirect_chain=chain,
                is_shortened=known_shortener,
                was_shortened=known_shortener,
                hop_count=0,
                status_codes=[],
                ssrf_blocked=True,
                ssrf_reason=str(exc),
            )

        try:
            async with self._build_client() as client:
                for _ in range(self.max_hops):
                    resp = await client.head(current_url)
                    if resp.status_code in {405, 501}:
                        async with client.stream("GET", current_url) as stream_resp:
                            status_code = stream_resp.status_code
                            location = stream_resp.headers.get("location")
                    else:
                        status_code = resp.status_code
                        location = resp.headers.get("location")

                    status_codes.append(status_code)
                    if status_code in {301, 302, 303, 307, 308} and location:
                        parsed_cur = urlparse(current_url)
                        if location.startswith("/"):
                            next_url = urlunparse(
                                (parsed_cur.scheme, parsed_cur.netloc, location, "", "", "")
                            )
                        elif not re.match(r"^https?://", location, flags=re.IGNORECASE):
                            next_url = f"{parsed_cur.scheme}://{parsed_cur.netloc}/{location.lstrip('/')}"
                        else:
                            next_url = location

                        try:
                            assert_safe_public_url(next_url, dns_resolver=self._dns_resolver)
                        except SSRFBlockedError as exc:
                            ssrf_blocked = True
                            ssrf_reason = str(exc)
                            break

                        if next_url in chain:
                            break
                        chain.append(next_url)
                        current_url = next_url
                    else:
                        break
        except Exception as exc:
            trace_error = str(exc)

        hop_count = max(0, len(chain) - 1)
        is_shortened = known_shortener or hop_count > 0

        return RedirectTraceResult(
            original_url=raw_url.strip(),
            normalized_url=normalized,
            final_url=chain[-1],
            redirect_chain=chain,
            is_shortened=is_shortened,
            was_shortened=is_shortened,
            hop_count=hop_count,
            status_codes=status_codes,
            ssrf_blocked=ssrf_blocked,
            ssrf_reason=ssrf_reason,
            trace_error=trace_error,
        )


# Alias matching Step 2 prompt naming
RedirectExpander = RedirectTracer
