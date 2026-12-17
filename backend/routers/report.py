from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Literal

from fastapi import APIRouter, Query
from fastapi.responses import Response
from fpdf import FPDF
from fpdf.enums import XPos, YPos

from services.risk_aggregator import UnifiedRiskReport

router = APIRouter(prefix="/api/v1/report", tags=["Incident Reporting"])


def _latin1_safe(text: str) -> str:
    """Transliterate common Unicode punctuation so built-in PDF Helvetica renders cleanly."""
    if not text:
        return ""
    replacements = {
        "\u2192": "->",
        "\u2014": "-",
        "\u2013": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2022": "*",
        "\u20b9": "Rs.",
        "\u20ac": "EUR ",
        "\u00a3": "GBP ",
    }
    cleaned = text
    for src, dst in replacements.items():
        cleaned = cleaned.replace(src, dst)
    return cleaned.encode("latin-1", "replace").decode("latin-1")


def redact_sensitive_text(text: str) -> str:
    """Redact potential 6-digit OTPs, card/account numbers, and email local-parts before export."""
    if not text:
        return ""
    redacted = re.sub(r"\b(\d{4})\d{4,10}(\d{2,4})\b", r"\1****\2", text)
    redacted = re.sub(
        r"\b([a-zA-Z0-9._%+-]{2})[a-zA-Z0-9._%+-]*(@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b",
        r"\1***\2",
        redacted,
    )
    redacted = re.sub(
        r"(?i)(\b(?:otp|pin|passcode)\s*(?:is|:)?\s*)(\d{4,8})\b",
        r"\1[REDACTED]",
        redacted,
    )
    return redacted


def build_ioc_bundle(report: UnifiedRiskReport) -> Dict[str, Any]:
    """Generate a STIX 2.1-lite Threat Indicator Bundle (ioc_bundle.json) from a UnifiedRiskReport."""
    created_ts = report.created_at or datetime.now(timezone.utc).isoformat()
    objects: List[Dict[str, Any]] = []

    for url_item in report.url_results:
        if url_item.verdict in {"malicious", "suspicious"} or url_item.risk_score >= 30:
            objects.append(
                {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, url_item.final_url)}",
                    "created": created_ts,
                    "name": f"Suspicious URL ({url_item.verdict})",
                    "pattern_type": "stix",
                    "pattern": f"[url:value = '{url_item.final_url}']",
                    "x_scamguard_original_url": url_item.original_url,
                    "x_scamguard_redirect_chain": url_item.redirect_chain,
                    "x_scamguard_typosquat_target": url_item.typosquat_target,
                    "x_scamguard_domain_age_days": url_item.domain_age_days,
                    "x_scamguard_risk_score": url_item.risk_score,
                    "x_scamguard_flags": url_item.flags,
                }
            )

    for phone in report.extracted_entities.phone_numbers:
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_OID, f'phone:{phone}')}",
                "created": created_ts,
                "name": "Extracted Phone Number",
                "pattern_type": "stix",
                "pattern": f"[x-phone-number:value = '{phone}']",
            }
        )

    for wallet in report.extracted_entities.crypto_wallets:
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_OID, f'wallet:{wallet}')}",
                "created": created_ts,
                "name": "Extracted Cryptocurrency Wallet",
                "pattern_type": "stix",
                "pattern": f"[x-crypto-wallet:address = '{wallet}']",
            }
        )

    for handle in report.extracted_entities.payment_handles:
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_OID, f'handle:{handle}')}",
                "created": created_ts,
                "name": "Extracted Payment / UPI Handle",
                "pattern_type": "stix",
                "pattern": f"[x-payment-handle:value = '{handle}']",
            }
        )

    if report.nlp_assessment and report.nlp_assessment.tactics_detected:
        for tactic in report.nlp_assessment.tactics_detected:
            objects.append(
                {
                    "type": "attack-pattern",
                    "spec_version": "2.1",
                    "id": f"attack-pattern--{uuid.uuid5(uuid.NAMESPACE_OID, f'tactic:{tactic}')}",
                    "created": created_ts,
                    "name": tactic,
                }
            )

    return {
        "type": "bundle",
        "spec_version": "2.1-lite",
        "id": f"bundle--{report.scan_id}",
        "created": created_ts,
        "x_scamguard_summary": {
            "scan_id": report.scan_id,
            "input_type": report.input_type,
            "overall_score": report.overall_score,
            "risk_tier": report.risk_tier,
            "scam_category": report.scam_category,
            "red_flags_count": len(report.red_flags),
        },
        "objects": objects,
    }


def generate_incident_pdf(report: UnifiedRiskReport) -> bytes:
    """Render a clean, printable ScamGuard AI Incident Report PDF via fpdf2."""
    pdf = FPDF(orientation="P", unit="mm", format="A4")
    pdf.set_margins(left=12, top=12, right=12)
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    # Header banner
    pdf.set_fill_color(15, 23, 42)
    pdf.rect(0, 0, 210, 28, style="F")
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 16)
    pdf.set_xy(12, 7)
    pdf.cell(0, 7, "ScamGuard AI - Incident Assessment Report", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_x(12)
    pdf.cell(
        0,
        5,
        _latin1_safe(
            f"Scan ID: {report.scan_id}  |  Generated: {report.created_at}  |  Input: {report.input_type.upper()}"
        ),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )

    pdf.set_xy(12, 34)

    # Risk Score Gauge Box
    if report.risk_tier == "High Risk":
        r, g, b = 220, 38, 38
    elif report.risk_tier == "Suspicious":
        r, g, b = 217, 119, 6
    else:
        r, g, b = 5, 150, 105

    pdf.set_draw_color(226, 232, 240)
    pdf.set_fill_color(248, 250, 252)
    pdf.rect(12, 34, 186, 28, style="DF")

    pdf.set_xy(16, 37)
    pdf.set_text_color(r, g, b)
    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(68, 9, _latin1_safe(f"{report.overall_score} / 100 ({report.risk_tier})"))

    pdf.set_text_color(51, 65, 85)
    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(0, 9, _latin1_safe(f"Category: {report.scam_category}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # Visual gauge bar
    pdf.set_fill_color(226, 232, 240)
    pdf.rect(16, 48, 178, 4.5, style="F")
    fill_w = max(2.0, (report.overall_score / 100.0) * 178.0)
    pdf.set_fill_color(r, g, b)
    pdf.rect(16, 48, fill_w, 4.5, style="F")

    pdf.set_xy(16, 54.5)
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(71, 85, 105)
    pdf.cell(
        0,
        5,
        _latin1_safe(
            f"NLP Score: {report.score_breakdown.nlp_risk_score}  |  "
            f"Max URL Score: {report.score_breakdown.max_url_risk_score}  |  "
            f"Entity Bonus: {report.score_breakdown.entity_bonus}"
        ),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )

    pdf.set_xy(12, 66)

    def _section_heading(title: str) -> None:
        pdf.set_x(12)
        pdf.set_text_color(15, 23, 42)
        pdf.set_font("Helvetica", "B", 11)
        pdf.cell(0, 7, _latin1_safe(title), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_draw_color(203, 213, 225)
        pdf.line(12, pdf.get_y(), 198, pdf.get_y())
        pdf.ln(2)

    def _body_paragraph(text_val: str, line_h: float = 5.0) -> None:
        pdf.set_x(12)
        pdf.multi_cell(186, line_h, _latin1_safe(text_val), wrapmode="CHAR")

    # Summary Explanation
    _section_heading("Executive Summary")
    pdf.set_text_color(51, 65, 85)
    pdf.set_font("Helvetica", "", 9.5)
    _body_paragraph(report.plain_language_explanation)
    if report.override_applied and report.override_reason:
        pdf.ln(1)
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(r, g, b)
        _body_paragraph(f"Safety Calibration Note: {report.override_reason}")
    pdf.ln(3)

    # Redacted Content / Transcript
    if report.analyzed_text:
        _section_heading("Redacted Message / Voice Transcript Excerpt")
        pdf.set_text_color(51, 65, 85)
        pdf.set_font("Courier", "", 8.5)
        redacted_body = redact_sensitive_text(report.analyzed_text)[:1500]
        _body_paragraph(redacted_body, line_h=4.5)
        pdf.ln(3)

    # Detected Manipulation Tactics & Red Flags
    tactics = report.nlp_assessment.tactics_detected if report.nlp_assessment else []
    if tactics or report.red_flags:
        _section_heading("Detected Manipulation Tactics & Red Flags")
        pdf.set_text_color(51, 65, 85)
        if tactics:
            pdf.set_font("Helvetica", "B", 9)
            _body_paragraph(f"Tactics: {', '.join(tactics)}")
            pdf.ln(1)
        pdf.set_font("Helvetica", "", 9)
        for flag in report.red_flags[:12]:
            _body_paragraph(f"* {flag}")
        pdf.ln(3)

    # Inspected URLs & WHOIS Details
    if report.url_results:
        _section_heading("Inspected URLs, Redirect Chains & Domain Age")
        for idx, u in enumerate(report.url_results, start=1):
            pdf.set_font("Helvetica", "B", 9)
            pdf.set_text_color(15, 23, 42)
            age_txt = f"{u.domain_age_days} days" if u.domain_age_days is not None else "Unavailable"
            typo_txt = u.typosquat_target or "None"
            _body_paragraph(f"{idx}. [{u.verdict.upper()} | Score: {u.risk_score}] {u.final_url}")
            pdf.set_font("Helvetica", "", 8.5)
            pdf.set_text_color(71, 85, 105)
            chain_str = " -> ".join(u.redirect_chain) if u.redirect_chain else u.original_url
            _body_paragraph(
                f"   Redirect Chain: {chain_str}\n"
                f"   Domain Age: {age_txt}  |  Typosquat Target: {typo_txt}",
                line_h=4.5,
            )
            pdf.ln(1.5)
        pdf.ln(2)

    # Recommended Cybercrime Reporting Steps
    _section_heading("Recommended Actions & Cybercrime Reporting Steps")
    pdf.set_text_color(51, 65, 85)
    pdf.set_font("Helvetica", "", 9)
    for idx, action in enumerate(report.recommended_actions, start=1):
        _body_paragraph(f"{idx}. {action}")
    pdf.ln(2)
    pdf.set_font("Helvetica", "B", 8.5)
    _body_paragraph(
        "Reporting Helplines: India Cybercrime Portal (https://cybercrime.gov.in | Helpline 1930) | "
        "US FTC / IC3 (https://www.ic3.gov) | Retain screenshots and this IOC report for investigation.",
        line_h=4.5,
    )

    raw_output = pdf.output()
    return bytes(raw_output)


@router.post("/export")
async def export_incident_report(
    report: UnifiedRiskReport,
    format: Literal["pdf", "json"] = Query(
        default="pdf",
        description="Export format: 'pdf' for printable incident summary or 'json' for STIX-lite IOC bundle",
    ),
) -> Response:
    """
    Generate an exportable PDF Incident Summary or STIX-lite JSON IOC Bundle (`ioc_bundle.json`)
    from a completed `UnifiedRiskReport`.
    """
    if format == "json":
        bundle = build_ioc_bundle(report)
        return Response(
            content=json.dumps(bundle, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="ioc_bundle.json"'},
        )

    pdf_bytes = generate_incident_pdf(report)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="scamguard-report-{report.scan_id[:8]}.pdf"'},
    )
