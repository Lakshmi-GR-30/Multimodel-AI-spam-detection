from __future__ import annotations

import asyncio
import base64
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx
import tldextract
import whois
from pydantic import BaseModel, Field

from config import get_settings
from services.url_intelligence.lexical_analyzer import TRUSTED_SAFE_DOMAINS

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
TRUSTED_ACADEMIC_GOV_SUFFIXES = {"edu", "ac.in", "edu.in", "gov", "gov.in", "nic.in"}


class DomainReputationResult(BaseModel):
    registered_domain: str
    domain_age_days: Optional[int] = None
    is_newly_registered: bool = False
    is_young_domain: bool = False
    registrar: Optional[str] = None
    country: Optional[str] = None
    ssl_valid: Optional[bool] = None
    ssl_issuer: Optional[str] = None
    ssl_expired: Optional[bool] = None
    safe_browsing_flagged: bool = False
    safe_browsing_threats: List[str] = Field(default_factory=list)
    virustotal_malicious_count: Optional[int] = None
    virustotal_flagged: bool = False
    reputation_source: str = "whois+heuristic"
    reputation_score: int = Field(0, ge=0, le=100)
    notes: List[str] = Field(default_factory=list)


class DomainReputationAnalyzer:
    """
    Runs WHOIS age/registrar/country lookup, SSL/TLS certificate inspection,
    and Google Safe Browsing / VirusTotal threat feed lookups concurrently.
    """

    def __init__(self, whois_timeout: float = 4.0, ssl_timeout: float = 4.0) -> None:
        self.whois_timeout = whois_timeout
        self.ssl_timeout = ssl_timeout

    @staticmethod
    def _parse_creation_date(raw_date: Any) -> Optional[datetime]:
        if raw_date is None:
            return None
        if isinstance(raw_date, list):
            dates = [d for d in raw_date if isinstance(d, datetime)]
            if not dates:
                return None
            dt = min(dates)
        elif isinstance(raw_date, datetime):
            dt = raw_date
        elif isinstance(raw_date, str):
            for fmt in ("%Y-%m-%d", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%SZ"):
                try:
                    dt = datetime.strptime(raw_date.strip()[:19], fmt)
                    break
                except ValueError:
                    continue
            else:
                return None
        else:
            return None

        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt

    @staticmethod
    def _normalize_whois_field(val: Any) -> Optional[str]:
        if val is None:
            return None
        if isinstance(val, list):
            for item in val:
                if item:
                    return str(item).strip()
            return None
        text = str(val).strip()
        return text or None

    def _sync_whois(self, domain: str) -> Tuple[Optional[int], Optional[str], Optional[str]]:
        try:
            info = whois.whois(domain)
            created = self._parse_creation_date(getattr(info, "creation_date", None))
            registrar = self._normalize_whois_field(getattr(info, "registrar", None))
            country = self._normalize_whois_field(getattr(info, "country", None))
            if not created:
                return None, registrar, country
            age_days = max(0, (datetime.now(timezone.utc) - created).days)
            return age_days, registrar, country
        except Exception:
            return None, None, None

    async def _lookup_whois(self, domain: str) -> Tuple[Optional[int], Optional[str], Optional[str]]:
        if not domain or "." not in domain:
            return None, None, None
        try:
            return await asyncio.wait_for(asyncio.to_thread(self._sync_whois, domain), timeout=self.whois_timeout)
        except Exception:
            return None, None, None

    @staticmethod
    def _extract_cert_issuer(cert: Optional[Dict[str, Any]]) -> Optional[str]:
        if not cert:
            return None
        for rdn in cert.get("issuer", ()):
            for key, val in rdn:
                if key == "organizationName" and val:
                    return str(val)
        for rdn in cert.get("issuer", ()):
            for key, val in rdn:
                if key == "commonName" and val:
                    return str(val)
        return None

    async def _check_ssl(self, hostname: str) -> Tuple[Optional[bool], Optional[str], Optional[bool]]:
        """Connect over TLS (timeout 4s) to check cert validity, issuer, and expiry."""
        if not hostname or "." not in hostname:
            return None, None, None
        try:
            ctx = ssl.create_default_context()
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(hostname, 443, ssl=ctx, server_hostname=hostname),
                timeout=self.ssl_timeout,
            )
            ssl_obj = writer.get_extra_info("ssl_object")
            cert = ssl_obj.getpeercert() if ssl_obj else None
            issuer = self._extract_cert_issuer(cert)
            expired = False
            if cert and cert.get("notAfter"):
                try:
                    not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=timezone.utc
                    )
                    expired = not_after < datetime.now(timezone.utc)
                except ValueError:
                    pass
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return (not expired), issuer, expired
        except ssl.SSLCertVerificationError as exc:
            err_msg = str(exc).lower()
            is_expired = "expired" in err_msg
            return False, None, is_expired
        except ssl.SSLError:
            return False, None, None
        except Exception:
            return None, None, None

    @staticmethod
    async def _check_google_safe_browsing(url: str, api_key: str) -> List[str]:
        if not api_key:
            return []
        endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
        payload = {
            "client": {"clientId": "scamguard-ai", "clientVersion": "2.0.0"},
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(4.0)) as client:
                resp = await client.post(endpoint, json=payload)
                if resp.status_code == 200:
                    matches = resp.json().get("matches", [])
                    return [m.get("threatType", "THREAT") for m in matches]
        except Exception:
            pass
        return []

    @staticmethod
    async def _check_virustotal(url: str, api_key: str) -> Optional[int]:
        if not api_key:
            return None
        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("utf-8").strip("=")
        endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(4.0)) as client:
                resp = await client.get(endpoint, headers={"x-apikey": api_key})
                if resp.status_code == 200:
                    stats = (
                        resp.json()
                        .get("data", {})
                        .get("attributes", {})
                        .get("last_analysis_stats", {})
                    )
                    return int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))
        except Exception:
            pass
        return None

    async def analyze(self, url: str) -> DomainReputationResult:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        ext = _TLD_EXTRACTOR(host)
        reg_domain = (ext.top_domain_under_public_suffix or host).lower()

        settings = get_settings()
        sb_key = settings.effective_safe_browsing_key
        vt_key = settings.virustotal_api_key

        (age_days, registrar, country), (ssl_valid, ssl_issuer, ssl_expired), sb_threats, vt_count = (
            await asyncio.gather(
                self._lookup_whois(reg_domain),
                self._check_ssl(host),
                self._check_google_safe_browsing(url, sb_key),
                self._check_virustotal(url, vt_key),
            )
        )

        notes: List[str] = []
        score = 0
        sources = ["whois"]

        is_new = age_days is not None and age_days < 30
        is_young = age_days is not None and 30 <= age_days < 90

        is_trusted_entity = reg_domain in TRUSTED_SAFE_DOMAINS or (ext.suffix or "").lower() in TRUSTED_ACADEMIC_GOV_SUFFIXES

        if is_new:
            notes.append(f"Newly registered domain ({age_days} days old)")
            score += 50
        elif is_young:
            notes.append(f"Young domain ({age_days} days old — under 90 days)")
            score += 25
        elif age_days is None and not is_trusted_entity:
            notes.append("WHOIS creation date unavailable")
            score += 10

        if ssl_valid is False:
            if ssl_expired:
                notes.append("Expired SSL/TLS certificate")
            else:
                notes.append("Invalid or self-signed SSL/TLS certificate")
            score += 35
        elif ssl_valid is None and not is_trusted_entity:
            notes.append("HTTPS/SSL endpoint inactive or unreachable")
            score += 10

        sb_flagged = len(sb_threats) > 0
        if sb_key:
            sources.append("google_safe_browsing")
            if sb_flagged:
                notes.append(f"Flagged by Google Safe Browsing ({', '.join(sb_threats)})")
                score = max(score, 90)

        vt_flagged = vt_count is not None and vt_count >= 2
        if vt_key:
            sources.append("virustotal")
            if vt_count is not None and vt_count > 0:
                notes.append(f"Flagged by {vt_count} security vendor(s) on VirusTotal")
                score = max(score, 85 if vt_flagged else 60)

        if not sb_key and not vt_key:
            sources.append("heuristic")

        return DomainReputationResult(
            registered_domain=reg_domain,
            domain_age_days=age_days,
            is_newly_registered=is_new,
            is_young_domain=is_young,
            registrar=registrar,
            country=country,
            ssl_valid=ssl_valid,
            ssl_issuer=ssl_issuer,
            ssl_expired=ssl_expired,
            safe_browsing_flagged=sb_flagged,
            safe_browsing_threats=sb_threats,
            virustotal_malicious_count=vt_count,
            virustotal_flagged=vt_flagged,
            reputation_source="+".join(sources),
            reputation_score=min(score, 100),
            notes=notes,
        )
