from __future__ import annotations

import asyncio
import base64
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional

import httpx
import whois

from config import get_settings
from services.analyzers.url_analyzer import TRUSTED_BRAND_DOMAINS
from services.extractor import ExtractedUrlCandidate

TRUSTED_DOMAIN_SET = {
    domain for domains in TRUSTED_BRAND_DOMAINS.values() for domain in domains
} | {
    "github.com",
    "wikipedia.org",
    "stackoverflow.com",
    "bbc.com",
    "nytimes.com",
    "gov.uk",
    "usa.gov",
}


@dataclass
class UrlReputationFinding:
    registered_domain: str
    domain_age_days: Optional[int] = None
    is_newly_registered: bool = False
    ssl_valid: Optional[bool] = None
    reputation_source: str = "whois+heuristic"
    reputation_flagged: bool = False
    reputation_score: int = 0
    notes: List[str] = field(default_factory=list)


@dataclass
class ReputationAnalysisBatch:
    findings: Dict[str, UrlReputationFinding]
    aggregate_score: int
    has_malicious_reputation: bool
    red_flags: List[str]


def _parse_whois_creation_date(raw_date: object) -> Optional[datetime]:
    if raw_date is None:
        return None
    if isinstance(raw_date, list):
        valid_dates = [d for d in raw_date if isinstance(d, datetime)]
        if not valid_dates:
            return None
        dt = min(valid_dates)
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


def _sync_whois_lookup(domain: str) -> Optional[int]:
    try:
        info = whois.whois(domain)
        created = _parse_whois_creation_date(getattr(info, "creation_date", None))
        if not created:
            return None
        age_days = max(0, (datetime.now(timezone.utc) - created).days)
        return age_days
    except Exception:
        return None


async def _lookup_domain_age_days(domain: str, timeout: float = 3.5) -> Optional[int]:
    if not domain or "." not in domain:
        return None
    try:
        return await asyncio.wait_for(asyncio.to_thread(_sync_whois_lookup, domain), timeout=timeout)
    except Exception:
        return None


async def _check_ssl_availability(hostname: str, timeout: float = 3.0) -> Optional[bool]:
    if not hostname or "." not in hostname:
        return None
    try:
        ctx = ssl.create_default_context()
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(hostname, 443, ssl=ctx, server_hostname=hostname),
            timeout=timeout,
        )
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except ssl.SSLError:
        return False
    except Exception:
        return None


async def _check_google_safe_browsing(urls: List[str], api_key: str) -> Dict[str, List[str]]:
    """Hook for Google Safe Browsing v4 Lookup API."""
    if not api_key or not urls:
        return {}
    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    payload = {
        "client": {"clientId": "scamguard-ai", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": u} for u in urls],
        },
    }
    flagged: Dict[str, List[str]] = {}
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(4.0)) as client:
            resp = await client.post(endpoint, json=payload)
            if resp.status_code == 200:
                matches = resp.json().get("matches", [])
                for match in matches:
                    matched_url = match.get("threat", {}).get("url")
                    threat_type = match.get("threatType", "THREAT")
                    if matched_url:
                        flagged.setdefault(matched_url, []).append(threat_type)
    except Exception:
        pass
    return flagged


async def _check_virustotal(url: str, api_key: str) -> Optional[int]:
    """Hook for VirusTotal v3 URL Reputation API; returns malicious engine count if available."""
    if not api_key or not url:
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


async def _inspect_single_reputation(
    candidate: ExtractedUrlCandidate,
    gsb_matches: Dict[str, List[str]],
    vt_api_key: str,
    has_gsb: bool,
) -> UrlReputationFinding:
    reg_domain = (candidate.registered_domain or candidate.domain).lower()
    notes: List[str] = []
    score = 0
    flagged = False
    sources = ["whois"]

    # Skip heavy WHOIS/SSL if domain is already in our known safe allowlist, or run fast check
    age_days, ssl_valid, vt_hits = await asyncio.gather(
        _lookup_domain_age_days(reg_domain),
        _check_ssl_availability(candidate.domain),
        _check_virustotal(candidate.expanded_url, vt_api_key) if vt_api_key else asyncio.sleep(0, result=None),
    )

    if age_days is not None:
        if age_days < 30:
            notes.append(f"Newly registered domain ({age_days} days old — under 30-day threshold)")
            score += 50
        elif age_days < 90:
            notes.append(f"Young domain ({age_days} days old)")
            score += 20
    elif reg_domain not in TRUSTED_DOMAIN_SET:
        notes.append("WHOIS creation date unavailable (private or unresolvable registration)")
        score += 12

    if ssl_valid is False:
        notes.append("Invalid or untrusted SSL/TLS certificate on port 443")
        score += 35
    elif ssl_valid is None and reg_domain not in TRUSTED_DOMAIN_SET:
        notes.append("HTTPS/SSL endpoint unreachable or did not respond")
        score += 10

    if has_gsb:
        sources.append("google_safe_browsing")
        if candidate.expanded_url in gsb_matches or candidate.original_url in gsb_matches:
            threats = gsb_matches.get(candidate.expanded_url) or gsb_matches.get(candidate.original_url) or ["THREAT"]
            notes.append(f"Flagged by Google Safe Browsing ({', '.join(threats)})")
            score = max(score, 90)
            flagged = True

    if vt_api_key:
        sources.append("virustotal")
        if vt_hits is not None and vt_hits > 0:
            notes.append(f"Flagged by {vt_hits} security vendor(s) on VirusTotal")
            score = max(score, 85 if vt_hits >= 2 else 65)
            if vt_hits >= 2:
                flagged = True

    if not has_gsb and not vt_api_key:
        sources.append("heuristic")

    return UrlReputationFinding(
        registered_domain=reg_domain,
        domain_age_days=age_days,
        is_newly_registered=age_days is not None and age_days < 30,
        ssl_valid=ssl_valid,
        reputation_source="+".join(sources),
        reputation_flagged=flagged,
        reputation_score=min(score, 100),
        notes=notes,
    )


async def analyze_urls_reputation(candidates: List[ExtractedUrlCandidate]) -> ReputationAnalysisBatch:
    """Engine B: Domain Reputation & Metadata Analyzer."""
    if not candidates:
        return ReputationAnalysisBatch(
            findings={},
            aggregate_score=0,
            has_malicious_reputation=False,
            red_flags=[],
        )

    settings = get_settings()
    urls_to_check = list({c.expanded_url for c in candidates} | {c.original_url for c in candidates})
    sb_key = settings.effective_safe_browsing_key
    gsb_matches = await _check_google_safe_browsing(urls_to_check, sb_key)

    per_candidate = await asyncio.gather(
        *(
            _inspect_single_reputation(
                candidate=c,
                gsb_matches=gsb_matches,
                vt_api_key=settings.virustotal_api_key,
                has_gsb=bool(sb_key),
            )
            for c in candidates
        )
    )

    findings_map: Dict[str, UrlReputationFinding] = {}
    red_flags: List[str] = []
    for cand, rep in zip(candidates, per_candidate):
        findings_map[cand.original_url] = rep
        for note in rep.notes:
            msg = f"Reputation ({rep.registered_domain}): {note}."
            if msg not in red_flags:
                red_flags.append(msg)

    aggregate_score = max((f.reputation_score for f in per_candidate), default=0)
    has_malicious = any(f.reputation_flagged for f in per_candidate)

    return ReputationAnalysisBatch(
        findings=findings_map,
        aggregate_score=aggregate_score,
        has_malicious_reputation=has_malicious,
        red_flags=red_flags,
    )
