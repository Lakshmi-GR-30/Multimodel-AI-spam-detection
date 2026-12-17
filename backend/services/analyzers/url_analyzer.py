from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

import Levenshtein

from services.extractor import ExtractedUrlCandidate

# Canonical brand -> official registered domains
TRUSTED_BRAND_DOMAINS: Dict[str, Tuple[str, ...]] = {
    "paypal": ("paypal.com", "paypal.me"),
    "amazon": ("amazon.com", "amazon.co.uk", "amazon.in", "amazon.de", "amzn.to", "aws.amazon.com"),
    "google": ("google.com", "gmail.com", "youtube.com", "goo.gl", "g.co"),
    "microsoft": ("microsoft.com", "live.com", "outlook.com", "office.com", "azure.com"),
    "apple": ("apple.com", "icloud.com"),
    "netflix": ("netflix.com",),
    "meta": ("meta.com", "facebook.com", "instagram.com", "whatsapp.com"),
    "facebook": ("facebook.com", "fb.com"),
    "instagram": ("instagram.com",),
    "chase": ("chase.com", "jpmorgan.com", "jpmorganchase.com"),
    "bankofamerica": ("bankofamerica.com", "bofa.com"),
    "wellsfargo": ("wellsfargo.com",),
    "citibank": ("citi.com", "citibank.com"),
    "hsbc": ("hsbc.com", "hsbc.co.uk"),
    "barclays": ("barclays.com", "barclays.co.uk"),
    "usps": ("usps.com",),
    "fedex": ("fedex.com",),
    "dhl": ("dhl.com",),
    "ups": ("ups.com",),
    "irs": ("irs.gov",),
    "coinbase": ("coinbase.com",),
    "binance": ("binance.com",),
    "dropbox": ("dropbox.com",),
    "adobe": ("adobe.com",),
    "linkedin": ("linkedin.com",),
}

SUSPICIOUS_TLDS = {
    "xyz",
    "top",
    "click",
    "loan",
    "work",
    "gq",
    "tk",
    "ml",
    "cf",
    "ga",
    "buzz",
    "icu",
    "vip",
    "support",
    "cam",
    "rest",
    "surf",
    "monster",
    "cfd",
    "sbs",
    "shop",
}

SENSITIVE_PATH_KEYWORDS = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "update",
    "billing",
    "suspend",
    "suspended",
    "secure",
    "security",
    "account",
    "unlock",
    "confirm",
    "redelivery",
    "otp",
    "password",
    "wallet",
)

HOMOGLYPH_MAP = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "@": "a",
        "$": "s",
    }
)


@dataclass
class UrlTechnicalFinding:
    original_url: str
    expanded_url: str
    was_shortened: bool
    domain: str
    registered_domain: str
    subdomain: str
    tld: str
    technical_score: int = 0
    is_typosquatting: bool = False
    typosquat_target: Optional[str] = None
    levenshtein_distance: Optional[int] = None
    anomalies: List[str] = field(default_factory=list)


@dataclass
class UrlAnalysisBatch:
    findings: List[UrlTechnicalFinding]
    aggregate_score: int
    has_confirmed_typosquatting: bool
    red_flags: List[str]


def _normalize_confusables(label: str) -> str:
    """Normalize common leetspeak/homoglyph substitutions for comparison."""
    lowered = label.lower()
    replaced = lowered.translate(HOMOGLYPH_MAP)
    replaced = replaced.replace("rn", "m").replace("vv", "w").replace("cl", "d")
    return replaced


def _is_ip_hostname(hostname: str) -> bool:
    if not hostname:
        return False
    cleaned = hostname.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def _detect_typosquatting(
    registered_domain: str, subdomain: str
) -> Tuple[bool, Optional[str], Optional[int], Optional[str]]:
    """Detect Levenshtein typosquatting, homoglyph swaps, and brand impersonation."""
    reg_lower = registered_domain.lower()
    sub_lower = subdomain.lower()

    # Check if the registered domain is officially owned by a known brand
    for official_domains in TRUSTED_BRAND_DOMAINS.values():
        if reg_lower in official_domains:
            return False, None, 0, None

    # Extract SLD (second-level domain label before TLD)
    sld = reg_lower.split(".")[0] if "." in reg_lower else reg_lower
    sld_alnum = re.sub(r"[^a-z0-9]", "", sld)
    sld_norm = re.sub(r"[^a-z0-9]", "", _normalize_confusables(sld))

    best_brand: Optional[str] = None
    best_dist: Optional[int] = None
    best_reason: Optional[str] = None

    for brand in TRUSTED_BRAND_DOMAINS:
        # 1. Brand name embedded inside a lookalike domain (e.g., paypal-verify.com, secure-amazon-login.xyz)
        if len(brand) >= 4 and (brand in sld_alnum or brand in sld_norm):
            dist = Levenshtein.distance(sld_alnum, brand)
            return (
                True,
                brand,
                dist,
                f"Impersonates '{brand}' inside non-official domain '{registered_domain}'",
            )

        # 2. Brand name placed in subdomain to deceive users (e.g., paypal.com.verify-account.xyz)
        if len(brand) >= 4 and sub_lower:
            sub_norm = _normalize_confusables(sub_lower)
            if brand in sub_lower or brand in sub_norm:
                return (
                    True,
                    brand,
                    1,
                    f"Uses trusted brand '{brand}' in subdomain of untrusted domain '{registered_domain}'",
                )

        # 3. Direct Levenshtein distance / homoglyph similarity check on SLD
        if len(brand) >= 4 and abs(len(sld_alnum) - len(brand)) <= 2:
            raw_dist = Levenshtein.distance(sld_alnum, brand)
            norm_dist = Levenshtein.distance(sld_norm, brand)
            effective_dist = min(raw_dist, norm_dist)

            max_allowed = 1 if len(brand) <= 5 else 2
            # Avoid false positives on short unrelated words when raw_dist is large unless homoglyph normalized to exact brand
            if norm_dist == 0 or (1 <= raw_dist <= max_allowed):
                if best_dist is None or effective_dist < best_dist:
                    best_brand = brand
                    best_dist = effective_dist
                    if norm_dist == 0 and raw_dist > 0:
                        best_reason = (
                            f"Homoglyph/character-swap typosquatting of '{brand}' "
                            f"('{registered_domain}')"
                        )
                    else:
                        best_reason = (
                            f"Typosquatting similarity to '{brand}' "
                            f"(Levenshtein distance={effective_dist}) on '{registered_domain}'"
                        )

    if best_brand is not None:
        return True, best_brand, best_dist, best_reason

    return False, None, None, None


def analyze_single_url_technical(candidate: ExtractedUrlCandidate) -> UrlTechnicalFinding:
    parsed = urlparse(candidate.expanded_url)
    host = (candidate.domain or parsed.hostname or "").lower()
    reg_domain = (candidate.registered_domain or host).lower()
    subdomain = (candidate.subdomain or "").lower()
    tld = (candidate.tld or "").lower()

    anomalies: List[str] = []
    score = 0

    # 1. Typosquatting & brand impersonation
    is_typo, target_brand, lev_dist, typo_reason = _detect_typosquatting(reg_domain, subdomain)
    if is_typo and typo_reason:
        anomalies.append(typo_reason)
        score += 75

    # 2. IP-based hostname
    if _is_ip_hostname(host):
        anomalies.append(f"Uses raw IP address '{host}' instead of a registered domain name")
        score += 55

    # 3. Excessive subdomains
    sub_labels = [lbl for lbl in subdomain.split(".") if lbl and lbl != "www"]
    if len(sub_labels) >= 3:
        anomalies.append(f"Excessive subdomain nesting ({len(sub_labels)} levels: '{subdomain}')")
        score += 25
    elif len(sub_labels) == 2:
        anomalies.append(f"Multi-level subdomain structure ('{subdomain}')")
        score += 10

    # 4. Suspicious TLD
    tld_parts = [p for p in tld.split(".") if p]
    if any(part in SUSPICIOUS_TLDS for part in tld_parts):
        anomalies.append(f"Uses high-abuse top-level domain '.{tld}'")
        score += 25

    # 5. URL obfuscation (@ symbol, excessive % encoding, punycode, long URL)
    if "@" in candidate.expanded_url or "@" in candidate.original_url:
        anomalies.append("Contains '@' userinfo obfuscation designed to mask the real destination host")
        score += 45

    percent_encoded_count = len(re.findall(r"%[0-9a-fA-F]{2}", candidate.expanded_url))
    if percent_encoded_count >= 4:
        anomalies.append(f"Heavy percent-encoding obfuscation ({percent_encoded_count} encoded sequences)")
        score += 20

    if "xn--" in host:
        anomalies.append("Uses Punycode (IDN) encoding which can hide lookalike Unicode characters")
        score += 35

    if len(candidate.expanded_url) > 110:
        anomalies.append(f"Unusually long URL ({len(candidate.expanded_url)} characters)")
        score += 10

    # 6. Plain HTTP & suspicious credential-harvesting path keywords
    if parsed.scheme == "http":
        anomalies.append("Uses unencrypted HTTP instead of HTTPS")
        score += 10

    full_path = f"{parsed.path}?{parsed.query}".lower()
    matched_keywords = [kw for kw in SENSITIVE_PATH_KEYWORDS if kw in full_path]
    is_official = any(reg_domain in domains for domains in TRUSTED_BRAND_DOMAINS.values())
    if matched_keywords and not is_official:
        anomalies.append(
            f"Contains sensitive action keywords in URL path/query ({', '.join(matched_keywords[:3])})"
        )
        score += 18

    if candidate.was_shortened and candidate.expanded_url == candidate.original_url:
        anomalies.append("Shortened URL could not be expanded (destination hidden)")
        score += 20
    elif candidate.was_shortened:
        anomalies.append(f"Obfuscated via URL shortener (expanded to '{candidate.expanded_url}')")
        score += 10

    capped_score = min(score, 100)
    return UrlTechnicalFinding(
        original_url=candidate.original_url,
        expanded_url=candidate.expanded_url,
        was_shortened=candidate.was_shortened,
        domain=host,
        registered_domain=reg_domain,
        subdomain=subdomain,
        tld=tld,
        technical_score=capped_score,
        is_typosquatting=is_typo,
        typosquat_target=target_brand,
        levenshtein_distance=lev_dist,
        anomalies=anomalies,
    )


async def analyze_urls_technical(candidates: List[ExtractedUrlCandidate]) -> UrlAnalysisBatch:
    """Engine A: Technical URL Anomaly Detector."""
    if not candidates:
        return UrlAnalysisBatch(
            findings=[],
            aggregate_score=0,
            has_confirmed_typosquatting=False,
            red_flags=[],
        )

    findings = [analyze_single_url_technical(c) for c in candidates]
    aggregate_score = max(f.technical_score for f in findings)
    has_typo = any(f.is_typosquatting for f in findings)
    red_flags: List[str] = []
    for f in findings:
        for anomaly in f.anomalies:
            flag = f"Link '{f.domain or f.original_url}': {anomaly}."
            if flag not in red_flags:
                red_flags.append(flag)

    return UrlAnalysisBatch(
        findings=findings,
        aggregate_score=aggregate_score,
        has_confirmed_typosquatting=has_typo,
        red_flags=red_flags,
    )
