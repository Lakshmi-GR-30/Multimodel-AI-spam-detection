import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from main import app  # noqa: E402
from services.url_intelligence import (  # noqa: E402
    DomainReputationAnalyzer,
    DomainReputationResult,
    LexicalAnalyzer,
    RedirectTracer,
    UrlAnalysisResponse,
    UrlIntelligenceEngine,
    normalize_defanged_url,
)

client = TestClient(app)


def _public_dns_stub(_hostname: str):
    return ["93.184.216.34"]


def test_normalize_defanged_urls():
    assert normalize_defanged_url("hxxp://sbi-kyc-update[.]top/login") == "http://sbi-kyc-update.top/login"
    assert normalize_defanged_url("hxxps://paypa1(.)com[:]/verify") == "https://paypa1.com:/verify"
    assert normalize_defanged_url("secure-bank.xyz/auth") == "http://secure-bank.xyz/auth"


@pytest.mark.anyio
async def test_redirect_tracer_unshortens_and_handles_405_fallback():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, str(request.url)))
        url_str = str(request.url)
        if url_str == "http://bit.ly/bank-kyc":
            return httpx.Response(301, headers={"location": "https://tinyurl.com/step2"})
        if url_str == "https://tinyurl.com/step2":
            if request.method == "HEAD":
                return httpx.Response(405)
            return httpx.Response(302, headers={"location": "https://sbi-kyc-update.top/login"})
        return httpx.Response(200)

    transport = httpx.MockTransport(handler)
    tracer = RedirectTracer(
        client_factory=lambda: httpx.AsyncClient(transport=transport, follow_redirects=False),
        dns_resolver=_public_dns_stub,
    )

    result = await tracer.trace("http://bit.ly/bank-kyc")

    assert result.ssrf_blocked is False
    assert result.is_shortened is True
    assert result.hop_count == 2
    assert result.final_url == "https://sbi-kyc-update.top/login"
    assert result.redirect_chain == [
        "http://bit.ly/bank-kyc",
        "https://tinyurl.com/step2",
        "https://sbi-kyc-update.top/login",
    ]
    assert ("HEAD", "https://tinyurl.com/step2") in calls
    assert ("GET", "https://tinyurl.com/step2") in calls


@pytest.mark.anyio
async def test_redirect_tracer_caps_max_hops():
    hop_counter = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal hop_counter
        hop_counter += 1
        return httpx.Response(302, headers={"location": f"https://hop{hop_counter}.example.com/next"})

    transport = httpx.MockTransport(handler)
    tracer = RedirectTracer(
        max_hops=5,
        client_factory=lambda: httpx.AsyncClient(transport=transport, follow_redirects=False),
        dns_resolver=_public_dns_stub,
    )

    result = await tracer.trace("https://start.example.com/")
    assert result.hop_count == 5
    assert len(result.redirect_chain) == 6


@pytest.mark.anyio
async def test_redirect_tracer_blocks_direct_and_redirected_ssrf():
    http_called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal http_called
        http_called = True
        return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data/"})

    transport = httpx.MockTransport(handler)

    tracer_direct = RedirectTracer(
        client_factory=lambda: httpx.AsyncClient(transport=transport, follow_redirects=False),
    )
    for bad_url in (
        "http://127.0.0.1:8000/admin",
        "http://10.0.0.5/internal",
        "http://172.16.0.10/secret",
        "http://192.168.1.1/router",
        "http://169.254.169.254/latest/meta-data/",
        "http://localhost:5173/",
    ):
        res = await tracer_direct.trace(bad_url)
        assert res.ssrf_blocked is True, f"Expected SSRF block for {bad_url}"
        assert http_called is False

    tracer_dns = RedirectTracer(
        client_factory=lambda: httpx.AsyncClient(transport=transport, follow_redirects=False),
        dns_resolver=lambda _host: ["10.12.0.8"],
    )
    dns_res = await tracer_dns.trace("https://internal-probe.example.com/")
    assert dns_res.ssrf_blocked is True
    assert http_called is False

    tracer_hop = RedirectTracer(
        client_factory=lambda: httpx.AsyncClient(transport=transport, follow_redirects=False),
        dns_resolver=_public_dns_stub,
    )
    hop_res = await tracer_hop.trace("https://bit.ly/evil-redirect")
    assert hop_res.ssrf_blocked is True
    assert hop_res.final_url == "https://bit.ly/evil-redirect"


def test_lexical_analyzer_typosquatting_homoglyphs_ports_and_subdomains():
    analyzer = LexicalAnalyzer()

    # Leetspeak / homoglyph swaps (paypa1, arnazon, vv -> w)
    res_leet = analyzer.analyze("https://paypa1.com/signin")
    assert res_leet.is_typosquatting is True
    assert res_leet.typosquat_target == "paypal.com"
    assert res_leet.lexical_score >= 75

    res_rn = analyzer.analyze("https://arnazon.com/orders")
    assert res_rn.is_typosquatting is True
    assert res_rn.typosquat_target == "amazon.com"

    # RapidFuzz similarity >= 0.80
    res_fuzzy = analyzer.analyze("https://paypall.com/verify")
    assert res_fuzzy.is_typosquatting is True
    assert res_fuzzy.typosquat_target == "paypal.com"
    assert (res_fuzzy.jaro_winkler_similarity or 0) >= 0.80

    # Brand impersonation -> canonical target domain
    res_sbi = analyzer.analyze("https://sbi-kyc-update.top/login")
    assert res_sbi.is_typosquatting is True
    assert res_sbi.typosquat_target == "sbi.co.in"
    assert res_sbi.has_suspicious_tld is True

    # Brand in subdomain + excessive subdomain nesting + non-standard port
    res_sub = analyzer.analyze("https://login.security.update.paypal-check.com:8443/auth")
    assert res_sub.is_typosquatting is True
    assert res_sub.subdomain_depth >= 3
    assert res_sub.has_non_standard_port is True

    # Punycode IDN homograph
    puny_domain = "аpple.com".encode("idna").decode("ascii")
    res_puny = analyzer.analyze(f"https://{puny_domain}/login")
    assert res_puny.is_punycode is True
    assert res_puny.is_typosquatting is True
    assert res_puny.typosquat_target == "apple.com"

    # Official domains must NOT be flagged
    for safe_url in (
        "https://www.paypal.com/myaccount/summary",
        "https://onlinesbi.sbi/",
        "https://www.hdfcbank.com/",
        "https://www.amazon.in/gp/css/order-history",
    ):
        res_safe = analyzer.analyze(safe_url)
        assert res_safe.is_typosquatting is False, f"False positive on {safe_url}"
        assert res_safe.lexical_score < 30


@pytest.mark.anyio
async def test_domain_reputation_whois_age_tiers_and_ssl():
    rep_analyzer = DomainReputationAnalyzer()

    # < 30 days -> newly registered (High Risk)
    date_4d = datetime.now(timezone.utc) - timedelta(days=4)
    fake_whois_new = SimpleNamespace(creation_date=date_4d, registrar="NameCheap", country="US")
    with (
        patch("services.url_intelligence.reputation_analyzer.whois.whois", return_value=fake_whois_new),
        patch.object(rep_analyzer, "_check_ssl", new=AsyncMock(return_value=(True, "Let's Encrypt", False))),
    ):
        res_new = await rep_analyzer.analyze("https://sbi-kyc-update.top/login")

    assert res_new.is_newly_registered is True
    assert res_new.domain_age_days is not None and res_new.domain_age_days < 30
    assert res_new.registrar == "NameCheap"
    assert res_new.country == "US"
    assert res_new.ssl_issuer == "Let's Encrypt"
    assert res_new.reputation_score >= 50

    # 30-90 days -> young domain (Suspicious)
    date_45d = datetime.now(timezone.utc) - timedelta(days=45)
    fake_whois_young = SimpleNamespace(creation_date=date_45d, registrar="GoDaddy", country="IN")
    with (
        patch("services.url_intelligence.reputation_analyzer.whois.whois", return_value=fake_whois_young),
        patch.object(rep_analyzer, "_check_ssl", new=AsyncMock(return_value=(False, None, True))),
    ):
        res_young = await rep_analyzer.analyze("https://young-portal.example/home")

    assert res_young.is_young_domain is True
    assert res_young.ssl_valid is False
    assert res_young.ssl_expired is True
    assert any("Expired SSL/TLS" in n for n in res_young.notes)


@pytest.mark.anyio
async def test_url_check_batch_endpoint_v1_url_analyze():
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "http://bit.ly/3xyz":
            return httpx.Response(302, headers={"location": "https://sbi-kyc-update.top/login"})
        return httpx.Response(200)

    transport = httpx.MockTransport(handler)
    tracer = RedirectTracer(
        client_factory=lambda: httpx.AsyncClient(transport=transport, follow_redirects=False),
        dns_resolver=_public_dns_stub,
    )
    rep_analyzer = DomainReputationAnalyzer()

    async def fake_rep_analyze(url: str) -> DomainReputationResult:
        if "sbi-kyc-update.top" in url:
            return DomainReputationResult(
                registered_domain="sbi-kyc-update.top",
                domain_age_days=4,
                is_newly_registered=True,
                registrar="Test Registrar",
                country="US",
                ssl_valid=True,
                ssl_issuer="Let's Encrypt",
                reputation_source="whois+heuristic",
                reputation_score=50,
                notes=["Newly registered domain (4 days old)"],
            )
        return DomainReputationResult(
            registered_domain="paypal.com",
            domain_age_days=9000,
            is_newly_registered=False,
            registrar="MarkMonitor",
            country="US",
            ssl_valid=True,
            ssl_issuer="DigiCert Inc",
            reputation_source="whois+heuristic",
            reputation_score=0,
            notes=[],
        )

    engine = UrlIntelligenceEngine(
        tracer=tracer,
        lexical_analyzer=LexicalAnalyzer(),
        reputation_analyzer=rep_analyzer,
    )

    with (
        patch.object(rep_analyzer, "analyze", side_effect=fake_rep_analyze),
        patch("routers.url_check.get_url_intelligence_engine", return_value=engine),
    ):
        resp = client.post(
            "/api/v1/url/analyze",
            json={"urls": ["http://bit.ly/3xyz", "https://www.paypal.com/myaccount"]},
        )

    assert resp.status_code == 200
    parsed = UrlAnalysisResponse.model_validate(resp.json())
    assert len(parsed.results) == 2

    malicious_item = parsed.results[0]
    assert malicious_item.original_url == "http://bit.ly/3xyz"
    assert malicious_item.final_url == "https://sbi-kyc-update.top/login"
    assert malicious_item.redirect_chain == ["http://bit.ly/3xyz", "https://sbi-kyc-update.top/login"]
    assert malicious_item.domain_age_days == 4
    assert malicious_item.is_shortened is True
    assert malicious_item.typosquat_target == "sbi.co.in"
    assert malicious_item.risk_score >= 85
    assert malicious_item.verdict == "malicious"
    assert any("Newly registered domain" in f for f in malicious_item.flags)

    safe_item = parsed.results[1]
    assert safe_item.verdict == "safe"
    assert safe_item.risk_score < 30


def test_url_check_rejects_empty_and_unsafe_scheme():
    empty_resp = client.post("/api/v1/url/analyze", json={"urls": ["   "]})
    assert empty_resp.status_code == 422

    bad_resp = client.post("/api/v1/url/analyze", json={"urls": ["javascript:alert(1)"]})
    assert bad_resp.status_code == 400
    assert "Unsupported or unsafe URL scheme" in bad_resp.json()["detail"]
