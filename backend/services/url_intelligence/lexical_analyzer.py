from __future__ import annotations

import ipaddress
import re
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

import tldextract
from pydantic import BaseModel, Field
from rapidfuzz.distance import JaroWinkler, Levenshtein

from services.url_intelligence.expander import normalize_defanged_url

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

# Curated list of 55+ high-target phishing/impersonation brands -> official domains
BRAND_OFFICIAL_DOMAINS: Dict[str, Tuple[str, ...]] = {
    # Payments & Fintech
    "paypal": ("paypal.com", "paypal.me"),
    "stripe": ("stripe.com",),
    "razorpay": ("razorpay.com",),
    "paytm": ("paytm.com", "paytmbank.com"),
    "phonepe": ("phonepe.com",),
    "googlepay": ("pay.google.com", "gpay.app.goo.gl"),
    "bhim": ("bhimupi.org.in", "npci.org.in"),
    "venmo": ("venmo.com",),
    "cashapp": ("cash.app",),
    "zelle": ("zellepay.com",),
    "wise": ("wise.com",),
    "revolut": ("revolut.com",),
    # Global & Indian Banks
    "sbi": ("sbi.co.in", "onlinesbi.sbi", "bank.sbi"),
    "hdfc": ("hdfcbank.com", "hdfc.com"),
    "icici": ("icicibank.com", "icicigroupcompanies.com"),
    "axisbank": ("axisbank.com",),
    "kotak": ("kotak.com", "kotakbank.com"),
    "chase": ("chase.com", "jpmorgan.com", "jpmorganchase.com"),
    "bankofamerica": ("bankofamerica.com", "bofa.com"),
    "wellsfargo": ("wellsfargo.com",),
    "citibank": ("citi.com", "citibank.com"),
    "hsbc": ("hsbc.com", "hsbc.co.uk"),
    "barclays": ("barclays.com", "barclays.co.uk"),
    "capitalone": ("capitalone.com",),
    "americanexpress": ("americanexpress.com", "amex.com"),
    "discover": ("discover.com",),
    # E-commerce & Retail
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amzn.to", "aws.amazon.com"),
    "flipkart": ("flipkart.com",),
    "ebay": ("ebay.com",),
    "walmart": ("walmart.com",),
    "target": ("target.com",),
    "bestbuy": ("bestbuy.com",),
    # Big Tech & Cloud
    "google": ("google.com", "gmail.com", "youtube.com", "accounts.google.com", "g.co"),
    "microsoft": ("microsoft.com", "live.com", "outlook.com", "office.com", "azure.com"),
    "apple": ("apple.com", "icloud.com"),
    "netflix": ("netflix.com",),
    "spotify": ("spotify.com",),
    "adobe": ("adobe.com",),
    "dropbox": ("dropbox.com",),
    "docusign": ("docusign.com", "docusign.net"),
    "cloudflare": ("cloudflare.com",),
    "github": ("github.com",),
    # Social & Messaging
    "meta": ("meta.com", "facebook.com", "instagram.com", "whatsapp.com"),
    "facebook": ("facebook.com", "fb.com"),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com",),
    "linkedin": ("linkedin.com",),
    "telegram": ("telegram.org", "t.me"),
    "discord": ("discord.com", "discord.gg"),
    # Logistics & Government
    "fedex": ("fedex.com",),
    "dhl": ("dhl.com",),
    "usps": ("usps.com",),
    "ups": ("ups.com",),
    "irs": ("irs.gov",),
    "indiapost": ("indiapost.gov.in",),
    # Crypto Exchanges & Wallets
    "binance": ("binance.com", "binance.us"),
    "coinbase": ("coinbase.com",),
    "kraken": ("kraken.com",),
    "metamask": ("metamask.io",),
    "blockchain": ("blockchain.com",),
    "robinhood": ("robinhood.com",),
    # Gaming & Travel
    "steam": ("steampowered.com", "steamcommunity.com"),
    "uber": ("uber.com",),
    "airbnb": ("airbnb.com",),
}

TRUSTED_SAFE_DOMAINS = {
    domain for domains in BRAND_OFFICIAL_DOMAINS.values() for domain in domains
} | {
    "wikipedia.org",
    "python.org",
    "fastapi.tiangolo.com",
    "bbc.com",
    "nytimes.com",
    "gov.uk",
    "usa.gov",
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
    "zip",
    "mov",
    "fit",
    "date",
    "faith",
    "review",
}

SENSITIVE_PATH_KEYWORDS = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "kyc",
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
    "claim",
    "refund",
)

CONFUSABLE_CHAR_MAP = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "ј": "j",
        "ѕ": "s",
        "ԁ": "d",
        "ɡ": "g",
        "α": "a",
        "ε": "e",
        "ο": "o",
        "ρ": "p",
        "ι": "i",
    }
)

LEET_CHAR_MAP_L = str.maketrans(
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

LEET_CHAR_MAP_I = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "@": "a",
        "$": "s",
    }
)


class LexicalAnalysisResult(BaseModel):
    analyzed_url: str
    domain: str
    registered_domain: str
    subdomain: str = ""
    tld: str = ""
    lexical_score: int = Field(0, ge=0, le=100)
    is_typosquatting: bool = False
    typosquat_brand: Optional[str] = None
    typosquat_target: Optional[str] = None
    typosquat_method: Optional[str] = None
    levenshtein_distance: Optional[int] = None
    jaro_winkler_similarity: Optional[float] = None
    is_ip_hostname: bool = False
    is_punycode: bool = False
    has_suspicious_tld: bool = False
    has_userinfo_obfuscation: bool = False
    has_non_standard_port: bool = False
    subdomain_depth: int = 0
    anomalies: List[str] = Field(default_factory=list)


class LexicalAnalyzer:
    """
    Static lexical and structural anomaly detector for URLs using tldextract
    and rapidfuzz (Levenshtein + Jaro-Winkler) with homoglyph & Punycode normalization.
    """

    @staticmethod
    def _decode_punycode_label(label: str) -> str:
        lowered = label.lower()
        if lowered.startswith("xn--"):
            try:
                return lowered.encode("ascii").decode("idna")
            except Exception:
                return lowered
        return lowered

    @classmethod
    def _normalize_variants(cls, sld: str) -> List[str]:
        decoded = cls._decode_punycode_label(sld)
        ascii_confusable = decoded.translate(CONFUSABLE_CHAR_MAP)
        variants = []
        for char_map in (LEET_CHAR_MAP_L, LEET_CHAR_MAP_I):
            norm = ascii_confusable.translate(char_map)
            norm = norm.replace("rn", "m").replace("vv", "w").replace("cl", "d")
            norm_alnum = re.sub(r"[^a-z0-9]", "", norm)
            if norm_alnum and norm_alnum not in variants:
                variants.append(norm_alnum)
        return variants

    @staticmethod
    def _is_ip_hostname(hostname: str) -> bool:
        if not hostname:
            return False
        try:
            ipaddress.ip_address(hostname.strip("[]"))
            return True
        except ValueError:
            return False

    @classmethod
    def _detect_typosquatting(
        cls, registered_domain: str, subdomain: str, path_query: str
    ) -> Tuple[bool, Optional[str], Optional[str], Optional[str], Optional[int], Optional[float], Optional[str]]:
        reg_lower = registered_domain.lower()
        sub_lower = subdomain.lower()

        for official_domains in BRAND_OFFICIAL_DOMAINS.values():
            if reg_lower in official_domains:
                return False, None, None, None, 0, 1.0, None

        sld = reg_lower.split(".")[0] if "." in reg_lower else reg_lower
        sld_alnum = re.sub(r"[^a-z0-9]", "", cls._decode_punycode_label(sld).translate(CONFUSABLE_CHAR_MAP))
        norm_variants = cls._normalize_variants(sld)

        best_match: Optional[Tuple[str, str, str, int, float, str]] = None

        for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
            canonical_domain = official_domains[0]

            # 1. Exact homoglyph / Punycode lookalike match
            if any(v == brand for v in norm_variants) and sld_alnum != brand:
                sim = round(float(JaroWinkler.similarity(sld_alnum, brand)), 4)
                dist = int(Levenshtein.distance(sld_alnum, brand))
                return (
                    True,
                    brand,
                    canonical_domain,
                    "homoglyph",
                    dist,
                    sim,
                    f"Domain '{registered_domain}' mimics '{canonical_domain}' using lookalike characters",
                )

            # 2. Brand impersonation inside lookalike registered domain (e.g., sbi-kyc-update.top)
            if len(brand) >= 3 and any(brand in v for v in [sld_alnum, *norm_variants]):
                if len(brand) >= 4 or re.search(rf"(?:^|[^a-z]){re.escape(brand)}(?:$|[^a-z])", sld.lower()):
                    dist = int(Levenshtein.distance(sld_alnum, brand))
                    sim = round(float(JaroWinkler.similarity(sld_alnum, brand)), 4)
                    return (
                        True,
                        brand,
                        canonical_domain,
                        "brand_impersonation",
                        dist,
                        sim,
                        f"Brand impersonation detected (domain '{registered_domain}' mimics '{canonical_domain}')",
                    )

            # 3. Brand keyword stuffing in subdomain when root domain is unrelated
            if len(brand) >= 3 and sub_lower:
                sub_variants = [sub_lower, *cls._normalize_variants(sub_lower)]
                if any(
                    re.search(rf"(?:^|[.\-_0-9]){re.escape(brand)}(?:$|[.\-_0-9])", sv)
                    for sv in sub_variants
                ):
                    return (
                        True,
                        brand,
                        canonical_domain,
                        "subdomain_spoofing",
                        1,
                        0.95,
                        f"Brand keyword '{brand}' stuffed into subdomain of unrelated domain '{registered_domain}'",
                    )

            # 4. Brand keyword stuffing in URL path when root domain is unrelated (e.g., evil.com/paypal/login)
            if len(brand) >= 4 and re.search(rf"(?:^|[/_\-.]){re.escape(brand)}(?:$|[/_\-.])", path_query):
                return (
                    True,
                    brand,
                    canonical_domain,
                    "path_brand_stuffing",
                    2,
                    0.85,
                    f"Brand keyword '{brand}' stuffed into URL path on unrelated domain '{registered_domain}'",
                )

            # 5. Fuzzy similarity check (Jaro-Winkler >= 0.80 / Levenshtein)
            if len(brand) >= 4 and abs(len(sld_alnum) - len(brand)) <= 2:
                raw_dist = int(Levenshtein.distance(sld_alnum, brand))
                norm_dists = [int(Levenshtein.distance(v, brand)) for v in norm_variants]
                min_dist = min([raw_dist, *norm_dists]) if norm_dists else raw_dist
                sim = round(
                    max(
                        [float(JaroWinkler.similarity(sld_alnum, brand))]
                        + [float(JaroWinkler.similarity(v, brand)) for v in norm_variants]
                    ),
                    4,
                )

                max_edit = 1 if len(brand) <= 5 else 2
                if 1 <= min_dist <= max_edit and sim >= 0.80:
                    reason = (
                        f"Domain '{registered_domain}' mimics '{canonical_domain}' "
                        f"(similarity={sim:.2f}, edit_distance={min_dist})"
                    )
                    if best_match is None or min_dist < best_match[3] or (
                        min_dist == best_match[3] and sim > best_match[4]
                    ):
                        best_match = (
                            brand,
                            canonical_domain,
                            "levenshtein_jaro_winkler",
                            min_dist,
                            sim,
                            reason,
                        )

        if best_match is not None:
            b, canon, method, d, s, r = best_match
            return True, b, canon, method, d, s, r

        return False, None, None, None, None, None, None

    def analyze(self, url: str) -> LexicalAnalysisResult:
        normalized = normalize_defanged_url(url)
        parsed = urlparse(normalized)
        host = (parsed.hostname or "").lower()
        ext = _TLD_EXTRACTOR(host)
        reg_domain = (ext.top_domain_under_public_suffix or host).lower()
        subdomain = (ext.subdomain or "").lower()
        tld = (ext.suffix or "").lower()
        path_query = f"{parsed.path}?{parsed.query}".lower()

        anomalies: List[str] = []
        score = 0

        is_typo, brand, target_domain, method, lev_dist, jw_sim, typo_reason = (
            self._detect_typosquatting(reg_domain, subdomain, path_query)
        )
        if is_typo and typo_reason:
            anomalies.append(typo_reason)
            score += 75

        is_ip = self._is_ip_hostname(host)
        if is_ip:
            anomalies.append(f"Raw IP address used as hostname ('{host}')")
            score += 55

        sub_labels = [lbl for lbl in subdomain.split(".") if lbl and lbl != "www"]
        sub_depth = len(sub_labels)
        if sub_depth >= 3:
            anomalies.append(f"Excessive subdomain nesting ({sub_depth} levels: '{subdomain}')")
            score += 25
        elif sub_depth == 2:
            anomalies.append(f"Multi-level subdomain structure ('{subdomain}')")
            score += 10

        tld_parts = [p for p in tld.split(".") if p]
        has_bad_tld = any(p in SUSPICIOUS_TLDS for p in tld_parts)
        if has_bad_tld:
            anomalies.append(f"High-risk top-level domain (.{tld})")
            score += 25

        has_userinfo = "@" in (parsed.netloc or "") or "@" in normalized
        if has_userinfo:
            username_part = (parsed.username or "").lower()
            anomalies.append("Contains '@' userinfo obfuscation masking the true destination host")
            score += 55 if "." in username_part else 45
            if not is_typo and username_part:
                for b_name, b_domains in BRAND_OFFICIAL_DOMAINS.items():
                    if b_name in username_part:
                        is_typo = True
                        brand = b_name
                        target_domain = b_domains[0]
                        method = "userinfo_brand_masking"
                        anomalies.append(
                            f"Masks untrusted host '{host}' behind trusted brand '{b_domains[0]}' using '@' trick"
                        )
                        score = max(score, 85)
                        break

        is_punycode = "xn--" in host
        if is_punycode:
            anomalies.append("Uses Punycode (IDN) encoding which can hide lookalike characters")
            score += 35

        has_non_standard_port = False
        try:
            port = parsed.port
            if port is not None:
                expected_default = 443 if parsed.scheme == "https" else 80
                if port != expected_default:
                    has_non_standard_port = True
                    anomalies.append(f"Uses non-standard port (:{port})")
                    score += 20
        except ValueError:
            pass

        pct_count = len(re.findall(r"%[0-9a-fA-F]{2}", normalized))
        if pct_count >= 4:
            anomalies.append(f"Excessive URL percent-encoding obfuscation ({pct_count} sequences)")
            score += 20

        if len(normalized) > 110:
            anomalies.append(f"Unusually long URL ({len(normalized)} characters)")
            score += 10

        if parsed.scheme == "http":
            anomalies.append("Uses unencrypted HTTP instead of HTTPS")
            score += 10

        matched_kws = [kw for kw in SENSITIVE_PATH_KEYWORDS if kw in path_query]
        is_official = reg_domain in TRUSTED_SAFE_DOMAINS
        if matched_kws and not is_official:
            anomalies.append(
                f"Sensitive credential/action keywords in path or query ({', '.join(matched_kws[:4])})"
            )
            score += 18

        return LexicalAnalysisResult(
            analyzed_url=normalized,
            domain=host,
            registered_domain=reg_domain,
            subdomain=subdomain,
            tld=tld,
            lexical_score=min(score, 100),
            is_typosquatting=is_typo,
            typosquat_brand=brand,
            typosquat_target=target_domain,
            typosquat_method=method,
            levenshtein_distance=lev_dist,
            jaro_winkler_similarity=jw_sim,
            is_ip_hostname=is_ip,
            is_punycode=is_punycode,
            has_suspicious_tld=has_bad_tld,
            has_userinfo_obfuscation=has_userinfo,
            has_non_standard_port=has_non_standard_port,
            subdomain_depth=sub_depth,
            anomalies=anomalies,
        )
