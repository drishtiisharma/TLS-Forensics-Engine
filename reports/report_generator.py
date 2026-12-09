"""Generate JSON, HTML, and PDF Forensic Reports from TLS Analysis Results."""

from __future__ import annotations

import datetime
import html
import io
import json
from typing import Any, Dict

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def generate_json_report(report_bundle: Dict[str, Any]) -> str:
    """Serialize complete forensic bundle to formatted JSON."""
    return json.dumps(report_bundle, indent=2, default=str)


def generate_html_report(report_bundle: Dict[str, Any]) -> str:
    """Generate a self-contained dark-themed HTML forensic report."""
    meta = report_bundle.get("meta", {})
    cfg = report_bundle.get("module1_config", {})
    neg = cfg.get("negotiated", {})
    cert = report_bundle.get("module3_certificate", {})
    leaf = cert.get("leaf", {})
    kex = report_bundle.get("module4_key_exchange", {})
    beh = report_bundle.get("module5_behavior", {})
    findings = report_bundle.get("intelligence_findings", [])

    esc = html.escape

    findings_rows = ""
    for f in findings:
        findings_rows += f"""
        <div class="card">
          <div class="badge">{esc(str(f.get('confidence')))} Confidence | {esc(str(f.get('evidence_type')))}</div>
          <h3>{esc(str(f.get('title')))}</h3>
          <p><strong>Evidence:</strong> {esc(str(f.get('evidence')))}</p>
          <p>{esc(str(f.get('explanation')))}</p>
        </div>
        """

    trial_rows = ""
    for t in kex.get("trials", []):
        trial_rows += f"""
        <tr>
          <td>{esc(str(t.get('trial')))}</td>
          <td>{esc(str(t.get('negotiated_version')))}</td>
          <td>{esc(str(t.get('selected_group')))}</td>
          <td><code>{esc(str(t.get('key_share_preview')))}</code></td>
        </tr>
        """

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>TLS Cryptographic Forensics Report — {esc(str(meta.get('hostname', '')))}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0b111e; color: #e2e8f0; margin: 0; padding: 32px; line-height: 1.55; }}
  .container {{ max-width: 1000px; margin: 0 auto; }}
  h1 {{ color: #38bdf8; border-bottom: 1px solid #1e293b; padding-bottom: 12px; }}
  h2 {{ color: #34d399; margin-top: 28px; }}
  h3 {{ color: #f8fafc; margin: 6px 0; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; margin: 16px 0; }}
  .card {{ background: #111827; border: 1px solid #1f2937; border-left: 4px solid #38bdf8; border-radius: 8px; padding: 14px 18px; margin-bottom: 12px; }}
  .badge {{ font-size: 12px; color: #34d399; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 10px; background: #111827; }}
  th, td {{ border: 1px solid #1f2937; padding: 10px; text-align: left; font-size: 13px; }}
  th {{ background: #1e293b; color: #38bdf8; }}
  code {{ color: #93c5fd; font-size: 12px; }}
  .footer {{ margin-top: 36px; font-size: 12px; color: #94a3b8; border-top: 1px solid #1e293b; padding-top: 14px; }}
</style>
</head>
<body>
<div class="container">
  <h1>TLS Cryptographic Forensics Engine — Technical Report</h1>
  <p><strong>Target:</strong> {esc(str(meta.get('hostname')))}:{esc(str(meta.get('port')))} &nbsp;|&nbsp;
     <strong>Resolved IP:</strong> {esc(str(cfg.get('primary_ip')))} &nbsp;|&nbsp;
     <strong>Generated (UTC):</strong> {esc(str(meta.get('timestamp_utc')))}</p>

  <h2>1. Negotiated Cryptographic Summary</h2>
  <div class="grid">
    <div class="card"><div class="badge">TLS Version</div><h3>{esc(str(neg.get('negotiated_version')))}</h3></div>
    <div class="card"><div class="badge">Cipher Suite</div><h3>{esc(str(neg.get('cipher_name')))}</h3></div>
    <div class="card"><div class="badge">ALPN Protocol</div><h3>{esc(str(neg.get('alpn_protocol')))}</h3></div>
    <div class="card"><div class="badge">Leaf Public Key</div><h3>{esc(str(leaf.get('public_key', {}).get('curve_or_params')))}</h3></div>
  </div>

  <h2>2. Certificate Forensics</h2>
  <div class="card">
    <p><strong>Subject:</strong> {esc(str(leaf.get('subject')))}</p>
    <p><strong>Issuer:</strong> {esc(str(leaf.get('issuer')))}</p>
    <p><strong>Validity:</strong> {esc(str(leaf.get('not_before')))} to {esc(str(leaf.get('not_after')))} ({esc(str(leaf.get('days_remaining')))} days remaining)</p>
    <p><strong>Signature Algorithm / Hash:</strong> {esc(str(leaf.get('signature_algorithm')))} / {esc(str(leaf.get('signature_hash')))}</p>
    <p><strong>OS Trust Verified:</strong> {esc(str(cert.get('trust_store_verified')))} &nbsp;|&nbsp; <strong>Hostname SAN Match:</strong> {esc(str(cert.get('hostname_matches_san')))}</p>
  </div>

  <h2>3. Ephemeral Key-Exchange Experiment</h2>
  <p>{esc(str(kex.get('freshness_assessment')))}</p>
  <table>
    <thead><tr><th>Trial</th><th>TLS Version</th><th>Selected Group</th><th>Server Public Key Share (Preview)</th></tr></thead>
    <tbody>{trial_rows}</tbody>
  </table>

  <h2>4. Behavioral & Implementation Profile</h2>
  <div class="card">
    <p><strong>Cipher Preference:</strong> {esc(str(beh.get('cipher_preference_behavior')))}</p>
    <p><strong>GREASE Tolerant:</strong> {esc(str(beh.get('grease_tolerant')))} &nbsp;|&nbsp; <strong>PQC Hybrid Observed:</strong> {esc(str(beh.get('pqc_hybrid_observed')))}</p>
  </div>

  <h2>5. Cryptographic Intelligence Findings</h2>
  {findings_rows}

  <div class="footer">
    <strong>Methodology & Limitations:</strong> Generated via non-destructive public TLS handshake inspection.
    TLS 1.3 post-ServerHello handshake messages (EncryptedExtensions, Certificate, CertificateVerify, Finished) are encrypted on the wire and cannot be decrypted passively without endpoint traffic secrets.
  </div>
</div>
</body>
</html>
"""


def generate_pdf_report(report_bundle: Dict[str, Any]) -> bytes:
    """Generate a structured PDF forensic report using ReportLab."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ForensicTitle",
        parent=styles["Heading1"],
        fontSize=16,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=8,
    )
    h2_style = ParagraphStyle(
        "ForensicH2",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#0369a1"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "ForensicBody",
        parent=styles["BodyText"],
        fontSize=9.5,
        leading=13,
    )

    meta = report_bundle.get("meta", {})
    cfg = report_bundle.get("module1_config", {})
    neg = cfg.get("negotiated", {})
    cert = report_bundle.get("module3_certificate", {})
    leaf = cert.get("leaf", {})
    kex = report_bundle.get("module4_key_exchange", {})
    findings = report_bundle.get("intelligence_findings", [])

    story = [
        Paragraph("TLS Cryptographic Forensics Engine — Technical Report", title_style),
        Paragraph(
            f"<b>Target:</b> {meta.get('hostname')}:{meta.get('port')} | "
            f"<b>Primary IP:</b> {cfg.get('primary_ip')} | "
            f"<b>Timestamp (UTC):</b> {meta.get('timestamp_utc', datetime.datetime.now(datetime.timezone.utc).isoformat())}",
            body_style,
        ),
        Spacer(1, 10),
        Paragraph("1. Negotiated TLS & Certificate Summary", h2_style),
    ]

    summary_table_data = [
        ["Parameter", "Observed Value"],
        ["Negotiated TLS Version", str(neg.get("negotiated_version", "N/A"))],
        ["Negotiated Cipher Suite", str(neg.get("cipher_name", "N/A"))],
        ["ALPN Protocol", str(neg.get("alpn_protocol", "N/A"))],
        ["TLS Compression", str(neg.get("compression", "N/A"))],
        ["Leaf Public Key", str(leaf.get("public_key", {}).get("curve_or_params", "N/A"))],
        ["Leaf Signature Algorithm", f"{leaf.get('signature_algorithm')} ({leaf.get('signature_hash')})"],
        ["Certificate Validity", f"{leaf.get('not_before')} to {leaf.get('not_after')}"],
        ["Trust Verified / SAN Match", f"{cert.get('trust_store_verified')} / {cert.get('hostname_matches_san')}"],
    ]
    tbl = Table(summary_table_data, colWidths=[2.2 * inch, 4.8 * inch])
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(tbl)

    story.append(Paragraph("2. Ephemeral Key-Exchange Experiment", h2_style))
    story.append(Paragraph(str(kex.get("freshness_assessment", "")), body_style))

    story.append(Paragraph("3. Cryptographic Intelligence Findings", h2_style))
    for idx, f in enumerate(findings, 1):
        story.append(
            Paragraph(
                f"<b>{idx}. {f.get('title')}</b> [{f.get('confidence')} Confidence — {f.get('evidence_type')}]<br/>"
                f"<i>Evidence:</i> {f.get('evidence')}<br/>"
                f"{f.get('explanation')}",
                body_style,
            )
        )
        story.append(Spacer(1, 6))

    story.append(Paragraph("4. Operational Limitations", h2_style))
    story.append(
        Paragraph(
            "This forensic scan uses non-destructive public TLS handshakes. Private keys, session ticket keys, "
            "and TLS 1.3 encrypted handshake payloads (EncryptedExtensions, CertificateVerify, Finished) are never accessed or decrypted.",
            body_style,
        )
    )

    doc.build(story)
    return buf.getvalue()
