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
    assessment = report_bundle.get("cryptographic_assessment", {})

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

    assessment_findings_html = ""
    for finding in assessment.get("findings", []):
        recommendations = "".join(
            f"<li>{esc(str(value))}</li>"
            for value in finding.get("remediation_recommendations", [])
        )
        references = "".join(
            f"<li><strong>{esc(str(value.get('reference', '')))}</strong>: "
            f"{esc(str(value.get('relevance', '')))}</li>"
            for value in finding.get("standards_references", [])
        )
        evidence_json = json.dumps(finding.get("evidence", {}), indent=2, default=str)
        assessment_findings_html += f"""
        <div class="card">
          <div class="badge">{esc(str(finding.get('severity', 'Unknown')))} | "
          {esc(str(finding.get('confidence_level', 'Unknown')))} confidence | "
          {esc(str(finding.get('evidence_classification', 'Unknown')))} evidence</div>
          <h3>{esc(str(finding.get('vulnerability_name', 'Assessment finding')))}</h3>
          <p><strong>Rule ID:</strong> {esc(str(finding.get('rule_id', 'Unknown')))}</p>
          <p><strong>Vulnerability category:</strong> {esc(str(finding.get('vulnerability_category', 'Unknown')))}</p>
          <p><strong>Affected component:</strong> {esc(str(finding.get('affected_component', 'Unknown')))}</p>
          <p><strong>Observed parameter:</strong> {esc(str(finding.get('observed_parameter', 'Unknown')))}</p>
          <p><strong>Expected secure configuration:</strong> {esc(str(finding.get('expected_secure_configuration', 'Not Assessed')))}</p>
          <p><strong>Assessment status:</strong> {esc(str(finding.get('assessment_status', 'Unknown')))}</p>
          <p><strong>Attack category:</strong> {esc(str(finding.get('attack_category', 'Not Assessed')))}</p>
          <p><strong>Technical explanation:</strong> {esc(str(finding.get('technical_explanation', '')))}</p>
          <p><strong>Rule condition:</strong> {esc(str(finding.get('rule_condition', 'Not available')))}</p>
          <p><strong>Remediation:</strong></p><ul>{recommendations}</ul>
          <p><strong>Standards and references:</strong></p><ul>{references}</ul>
          <p><strong>Applicable CVEs:</strong> {esc(json.dumps(finding.get('applicable_cves', []), default=str))}</p>
          <p><strong>Supporting evidence:</strong></p><pre>{esc(evidence_json)}</pre>
        </div>
        """

    assessment_summary = assessment.get("summary", {})
    severity_html = "".join(
        f"<li><strong>{esc(str(severity))}:</strong> {esc(str(count))}</li>"
        for severity, count in assessment_summary.get("severity_distribution", {}).items()
    )
    component_html = "".join(
        f"<li>{esc(str(component))}: {esc(str(count))}</li>"
        for component, count in assessment_summary.get("affected_components", {}).items()
    )
    category_html = "".join(
        f"<li>{esc(str(category))}: {esc(str(count))}</li>"
        for category, count in assessment_summary.get("vulnerability_categories", {}).items()
    )
    attack_surface_html = "".join(
        f"""<div class="card"><h3>{esc(str(item.get('attack_category', 'Unknown')))}</h3>
        <p><strong>Relevance:</strong> {esc(str(item.get('relevance', 'Unknown')))}</p>
        <p><strong>Necessary preconditions:</strong> {esc(str(item.get('necessary_preconditions', 'Unknown')))}</p>
        <p><strong>Observed evidence:</strong> {esc(json.dumps(item.get('observed_evidence', 'Unknown'), default=str))}</p>
        <p><strong>Limitations:</strong> {esc(str(item.get('limitations', 'Not Assessed')))}</p></div>"""
        for item in assessment.get("cryptographic_attack_surface", [])
    )
    coverage_html = "".join(
        f"<tr><td>{esc(str(area))}</td><td>{esc(str(details.get('status', 'Unknown')))}</td>"
        f"<td>{esc(str(details.get('detail', '')))}</td></tr>"
        for area, details in assessment.get("coverage", {}).items()
    )
    not_assessed_html = "".join(
        f"<li>{esc(str(value))}</li>" for value in assessment.get("not_assessed", [])
    )
    assessment_limitations_html = "".join(
        f"<li>{esc(str(value))}</li>" for value in assessment.get("limitations", [])
    )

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
  pre {{ white-space: pre-wrap; overflow-wrap: anywhere; color: #cbd5e1; background: #0b111e; padding: 10px; }}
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

  <h2>6. Cryptographic Vulnerability Assessment</h2>
  <div class="card">
    <h3>{esc(str(assessment.get('overall_posture', 'Not available')))}</h3>
    <p>{esc(str(assessment.get('methodology', 'Assessment data is not present in this report bundle.')))}</p>
    <p><strong>Finding count:</strong> {esc(str(assessment_summary.get('finding_count', 0)))}</p>
    <p><strong>Severity distribution:</strong></p><ul>{severity_html}</ul>
    <p><strong>Affected components:</strong></p><ul>{component_html}</ul>
    <p><strong>Vulnerability categories:</strong></p><ul>{category_html}</ul>
  </div>
  {assessment_findings_html or '<p>No rule-triggering findings were recorded; review coverage before inferring security.</p>'}
  <h2>7. Cryptographic Attack Surface Analysis</h2>
  <p>Attack categories indicate conditional or theoretical relevance, not confirmed exploitability.</p>
  {attack_surface_html}
  <h2>8. Assessment Coverage and Unknowns</h2>
  <table><thead><tr><th>Area</th><th>Status</th><th>Limitations</th></tr></thead><tbody>{coverage_html}</tbody></table>
  <h3>Not assessed</h3><ul>{not_assessed_html}</ul>
  <h3>Assessment limitations</h3><ul>{assessment_limitations_html}</ul>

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
    assessment = report_bundle.get("cryptographic_assessment", {})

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

    assessment_summary = assessment.get("summary", {})
    story.append(Paragraph("4. Cryptographic Vulnerability Assessment", h2_style))
    story.append(
        Paragraph(
            html.escape(str(assessment.get("overall_posture", "Assessment data not available")))
            + "<br/>"
            + html.escape(str(assessment.get("methodology", "")))
            + "<br/><b>Finding count:</b> "
            + html.escape(str(assessment_summary.get("finding_count", 0))),
            body_style,
        )
    )
    for severity, count in assessment_summary.get("severity_distribution", {}).items():
        story.append(Paragraph(f"<b>{html.escape(str(severity))}:</b> {html.escape(str(count))}", body_style))
    for label, values in (
        ("Affected components", assessment_summary.get("affected_components", {})),
        ("Vulnerability categories", assessment_summary.get("vulnerability_categories", {})),
    ):
        story.append(Paragraph(f"<b>{label}:</b> {html.escape(json.dumps(values, default=str))}", body_style))

    def report_value(value: Any) -> str:
        if isinstance(value, (dict, list)):
            text = json.dumps(value, indent=2, default=str)
        else:
            text = str(value)
        return html.escape(text).replace("\n", "<br/>")

    for idx, finding in enumerate(assessment.get("findings", []), 1):
        story.append(Paragraph(
            f"<b>{idx}. {report_value(finding.get('vulnerability_name', 'Assessment finding'))}</b>",
            body_style,
        ))
        for label, key in (
            ("Rule ID", "rule_id"),
            ("Vulnerability category", "vulnerability_category"),
            ("Severity", "severity"),
            ("Affected component", "affected_component"),
            ("Observed parameter", "observed_parameter"),
            ("Expected secure configuration", "expected_secure_configuration"),
            ("Technical explanation", "technical_explanation"),
            ("Attack category", "attack_category"),
            ("Confidence", "confidence_level"),
            ("Evidence classification", "evidence_classification"),
            ("Assessment status", "assessment_status"),
            ("Rule condition", "rule_condition"),
            ("Remediation recommendations", "remediation_recommendations"),
            ("Standards and references", "standards_references"),
            ("Applicable CVEs", "applicable_cves"),
            ("Supporting evidence", "evidence"),
        ):
            story.append(Paragraph(f"<b>{label}:</b> {report_value(finding.get(key, 'Unknown'))}", body_style))
        story.append(Spacer(1, 6))

    story.append(Paragraph("5. Cryptographic Attack Surface Analysis", h2_style))
    story.append(Paragraph(
        "Attack categories indicate conditional or theoretical relevance, not confirmed exploitability.",
        body_style,
    ))
    for surface in assessment.get("cryptographic_attack_surface", []):
        story.append(Paragraph(f"<b>{report_value(surface.get('attack_category', 'Unknown'))}</b>", body_style))
        for label, key in (
            ("Relevance", "relevance"),
            ("Necessary preconditions", "necessary_preconditions"),
            ("Observed evidence", "observed_evidence"),
            ("Limitations", "limitations"),
        ):
            story.append(Paragraph(f"<b>{label}:</b> {report_value(surface.get(key, 'Unknown'))}", body_style))
        story.append(Spacer(1, 4))

    story.append(Paragraph("6. Assessment Coverage and Unknowns", h2_style))
    for area, details in assessment.get("coverage", {}).items():
        story.append(Paragraph(
            f"<b>{report_value(area)} — {report_value(details.get('status', 'Unknown'))}:</b> "
            f"{report_value(details.get('detail', ''))}",
            body_style,
        ))
    for label, values in (
        ("Not assessed", assessment.get("not_assessed", [])),
        ("Assessment limitations", assessment.get("limitations", [])),
    ):
        story.append(Paragraph(f"<b>{label}</b>", body_style))
        for value in values:
            story.append(Paragraph(f"• {report_value(value)}", body_style))

    story.append(Paragraph("7. Operational Limitations", h2_style))
    story.append(
        Paragraph(
            "This forensic scan uses non-destructive public TLS handshakes. Private keys, session ticket keys, "
            "and TLS 1.3 encrypted handshake payloads (EncryptedExtensions, CertificateVerify, Finished) are never accessed or decrypted.",
            body_style,
        )
    )

    doc.build(story)
    return buf.getvalue()
