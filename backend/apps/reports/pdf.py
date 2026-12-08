"""PDF reports with ReportLab. Pure: takes plain dictionaries, returns bytes.

Everything in a report that came from a scanned website (header values,
certificate names, cookie names) is untrusted. ReportLab's Paragraph parses
a small markup language, so every piece of text is escaped before it is
placed in a Paragraph, and evidence is rendered with Preformatted, which does
not interpret markup at all.
"""

from __future__ import annotations

import io
import json
from datetime import datetime, timezone
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

SEVERITY_COLORS = {
    "critical": colors.HexColor("#b91c1c"),
    "high": colors.HexColor("#c2410c"),
    "medium": colors.HexColor("#b45309"),
    "low": colors.HexColor("#0369a1"),
    "info": colors.HexColor("#475569"),
}
STATUS_LABELS = {
    "pass": "Pass",
    "fail": "Fail",
    "warn": "Warning",
    "error": "Could not check",
    "not_applicable": "Not applicable",
}
CHANGE_LABELS = {
    "resolved": "Resolved",
    "regressed": "Regressed",
    "new": "New",
    "persisting": "Still present",
    "unverified": "Not verified",
    "unchanged": "Unchanged",
}
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
INK = colors.HexColor("#0f172a")
MUTED = colors.HexColor("#475569")
RULE = colors.HexColor("#cbd5e1")
BRAND = colors.HexColor("#0f766e")

METHODOLOGY = [
    "The hostname's ownership was verified through a DNS TXT record before assessment, and re-checked when the scan started.",
    "The hostname was resolved once; every connection went to those addresses only, after confirming each one is a public internet address.",
    "One GET request for / was made over HTTP (port 80) and HTTPS (port 443). Redirects were followed only on the same hostname, at most 5 hops. Only response headers were read; page content was not downloaded or executed.",
    "The TLS certificate was inspected and verified against public certificate authorities and the hostname.",
    "DNS records (A, AAAA, CAA, SPF, DMARC and DNSSEC status) were queried through public resolvers.",
]
LIMITATIONS = [
    "This is a passive configuration assessment, not a penetration test or vulnerability scan. It does not test application logic, forms, logins, plugins or server software versions.",
    "Only the landing page of one hostname was assessed. Other hostnames (for example www and non-www variants) and pages behind a login may be configured differently.",
    "Cookies set after login are not visible to this assessment.",
    "Results reflect the configuration at the time of the scan. Configuration can change at any time.",
    "The score measures conformance with the checks listed in this report. A high score does not mean the website is secure.",
]


def _styles():
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("title", parent=base["Title"], fontName="Helvetica-Bold", fontSize=18, leading=22, textColor=INK, alignment=TA_LEFT, spaceAfter=2 * mm),
        "subtitle": ParagraphStyle("subtitle", parent=base["Normal"], fontSize=10, leading=13, textColor=MUTED),
        "h2": ParagraphStyle("h2", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=13, leading=16, textColor=INK, spaceBefore=6 * mm, spaceAfter=2 * mm),
        "h3": ParagraphStyle("h3", parent=base["Heading3"], fontName="Helvetica-Bold", fontSize=10.5, leading=13, textColor=INK, spaceBefore=4 * mm, spaceAfter=1 * mm),
        "body": ParagraphStyle("body", parent=base["Normal"], fontSize=9.5, leading=12.5, textColor=INK),
        "small": ParagraphStyle("small", parent=base["Normal"], fontSize=8.5, leading=11, textColor=MUTED),
        "cell": ParagraphStyle("cell", parent=base["Normal"], fontSize=8.5, leading=10.5, textColor=INK),
        "code": ParagraphStyle("code", parent=base["Code"], fontName="Courier", fontSize=7.5, leading=9.2, textColor=INK, backColor=colors.HexColor("#f1f5f9"), borderPadding=3, leftIndent=2, rightIndent=2),
        "score": ParagraphStyle("score", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=30, leading=34, textColor=BRAND),
    }


def esc(value: Any) -> str:
    return escape("" if value is None else str(value))


def _fmt_time(value: Any) -> str:
    if not value:
        return "-"
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return value
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _evidence_text(evidence: Any, limit: int = 1800) -> str:
    try:
        text = json.dumps(evidence, indent=1, ensure_ascii=False, sort_keys=True, default=str)
    except (TypeError, ValueError):
        text = str(evidence)
    if len(text) > limit:
        text = text[:limit] + "\n... (truncated)"
    return text


def _footer(generated: str):
    def draw(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(18 * mm, 10 * mm, f"VeriHarden report generated {generated}. Confidential: contains details of the assessed site's configuration.")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    return draw


def _document(buffer: io.BytesIO, title: str) -> SimpleDocTemplate:
    return SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=16 * mm,
        bottomMargin=18 * mm,
        title=title,
        author="VeriHarden",
    )


def _kv_table(rows: list[tuple[str, str]], s) -> Table:
    data = [[Paragraph(f"<b>{esc(k)}</b>", s["cell"]), Paragraph(esc(v), s["cell"])] for k, v in rows]
    table = Table(data, colWidths=[42 * mm, None])
    table.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.25, RULE), ("BOTTOMPADDING", (0, 0), (-1, -1), 3), ("TOPPADDING", (0, 0), (-1, -1), 3)]))
    return table


def _bullets(items: list[str], s) -> list:
    return [Paragraph(f"• {esc(item)}", s["body"]) for item in items]


def _severity_tag(severity: str) -> str:
    color = SEVERITY_COLORS.get(severity, MUTED).hexval()[2:]
    return f'<font color="#{color}"><b>{esc(severity.upper())}</b></font>'


def render_scan_report(payload: dict[str, Any]) -> bytes:
    s = _styles()
    buffer = io.BytesIO()
    generated = _fmt_time(payload.get("generated_at") or datetime.now(timezone.utc))
    doc = _document(buffer, f"VeriHarden assessment: {payload['hostname']}")
    story: list = [
        Paragraph("Security Configuration Assessment", s["title"]),
        Paragraph(esc(payload["hostname"]), s["subtitle"]),
        Spacer(1, 4 * mm),
    ]

    score = payload.get("score")
    complete = payload.get("score_complete", False)
    score_text = f"{score}/100" if score is not None else "n/a"
    story += [
        Paragraph(esc(score_text), s["score"]),
        Paragraph(("Score complete." if complete else "Score incomplete: some checks could not run, so this score should not be compared with others.") + " " + esc(payload.get("scope_statement", "")), s["small"]),
        Spacer(1, 4 * mm),
    ]

    addresses = payload.get("resolved_ips") or {}
    story.append(
        _kv_table(
            [
                ("Hostname", payload["hostname"]),
                ("Scan ID", payload.get("scan_id", "")),
                ("Started", _fmt_time(payload.get("started_at"))),
                ("Completed", _fmt_time(payload.get("completed_at"))),
                ("Addresses", ", ".join((addresses.get("a") or []) + (addresses.get("aaaa") or [])) or "-"),
                ("Engine / ruleset", f"{payload.get('engine_version', '')} / {payload.get('ruleset_version', '')}"),
            ],
            s,
        )
    )

    results = payload.get("results", [])
    findings = [r for r in results if r["status"] in ("fail", "warn")]
    findings.sort(key=lambda r: (SEVERITY_ORDER.index(r["severity"]) if r["severity"] in SEVERITY_ORDER else 9, r["title"], r.get("subject", "")))
    counts = {sev: sum(1 for r in findings if r["severity"] == sev) for sev in SEVERITY_ORDER}
    passed = [r for r in results if r["status"] == "pass"]
    other = [r for r in results if r["status"] in ("error", "not_applicable")]

    story.append(Paragraph("Summary", s["h2"]))
    summary_rows = [[Paragraph(f"<b>{esc(sev.capitalize())}</b>", s["cell"]) for sev in SEVERITY_ORDER] + [Paragraph("<b>Passed</b>", s["cell"])]]
    summary_rows.append([Paragraph(str(counts[sev]), s["cell"]) for sev in SEVERITY_ORDER] + [Paragraph(str(len(passed)), s["cell"])])
    summary = Table(summary_rows, colWidths=[28 * mm] * 6)
    summary.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, RULE), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f8fafc"))]))
    story.append(summary)

    story.append(Paragraph("Findings", s["h2"]))
    if not findings:
        story.append(Paragraph("No findings: every applicable check passed.", s["body"]))
    for item in findings:
        remediation = item.get("remediation") or {}
        subject = f" ({esc(item['subject'])})" if item.get("subject") else ""
        block = [
            Paragraph(f"{_severity_tag(item['severity'])} &nbsp; {esc(item['title'])}{subject} &nbsp; <font color='#475569'>{esc(STATUS_LABELS.get(item['status'], item['status']))}</font>", s["h3"]),
            Paragraph(esc(item.get("summary", "")), s["body"]),
        ]
        if remediation.get("risk"):
            block.append(Paragraph(f"<b>Why it matters.</b> {esc(remediation['risk'])}", s["body"]))
        if remediation.get("fix_summary"):
            block.append(Paragraph(f"<b>How to fix.</b> {esc(remediation['fix_summary'])}", s["body"]))
        if remediation.get("caution"):
            block.append(Paragraph(f"<b>Caution.</b> {esc(remediation['caution'])}", s["small"]))
        block.append(Spacer(1, 1.5 * mm))
        block.append(Paragraph("Evidence", s["small"]))
        block.append(Preformatted(_evidence_text(item.get("evidence", {})), s["code"], maxLineLength=100))
        story.append(KeepTogether(block[:3]))
        story += block[3:]

    if passed:
        story.append(Paragraph("Passed checks", s["h2"]))
        rows = [[Paragraph("<b>Check</b>", s["cell"]), Paragraph("<b>Result</b>", s["cell"])]]
        for item in sorted(passed, key=lambda r: (r["category"], r["title"], r.get("subject", ""))):
            label = item["title"] + (f" ({item['subject']})" if item.get("subject") else "")
            rows.append([Paragraph(esc(label), s["cell"]), Paragraph(esc(item.get("summary", "")), s["cell"])])
        table = Table(rows, colWidths=[60 * mm, None], repeatRows=1)
        table.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.25, RULE)]))
        story.append(table)

    if other:
        story.append(Paragraph("Not applicable or could not be checked", s["h2"]))
        for item in other:
            story.append(Paragraph(f"<b>{esc(item['title'])}</b>: {esc(item.get('summary', ''))}", s["body"]))

    story.append(Paragraph("Methodology", s["h2"]))
    story += _bullets(payload.get("methodology") or METHODOLOGY, s)
    story.append(Paragraph("Limitations and disclaimer", s["h2"]))
    story += _bullets(payload.get("limitations") or LIMITATIONS, s)

    doc.build(story, onFirstPage=_footer(generated), onLaterPages=_footer(generated))
    return buffer.getvalue()


def render_comparison_report(payload: dict[str, Any]) -> bytes:
    s = _styles()
    buffer = io.BytesIO()
    generated = _fmt_time(payload.get("generated_at") or datetime.now(timezone.utc))
    doc = _document(buffer, f"VeriHarden remediation proof: {payload['hostname']}")
    base, target = payload["base"], payload["target"]
    story: list = [
        Paragraph("Remediation Proof Report", s["title"]),
        Paragraph(esc(payload["hostname"]), s["subtitle"]),
        Spacer(1, 4 * mm),
        Paragraph(
            "This report compares two assessments of the same hostname. A finding is shown as resolved only when the later assessment recorded a passing result for the same check, based on new evidence.",
            s["body"],
        ),
        Spacer(1, 3 * mm),
    ]

    def score_text(scan):
        if scan.get("score") is None:
            return "n/a"
        return f"{scan['score']}/100" + ("" if scan.get("score_complete") else " (incomplete)")

    delta = payload.get("score_delta")
    rows = [
        ("Before", f"{_fmt_time(base.get('completed_at'))}  -  score {score_text(base)}  -  scan {base.get('id', '')}"),
        ("After", f"{_fmt_time(target.get('completed_at'))}  -  score {score_text(target)}  -  scan {target.get('id', '')}"),
        ("Score change", "not comparable (a scan was incomplete)" if delta is None else f"{delta:+d} points"),
    ]
    story.append(_kv_table(rows, s))

    summary = payload.get("summary", {})
    story.append(Paragraph("Summary of changes", s["h2"]))
    header = [Paragraph(f"<b>{esc(CHANGE_LABELS[c])}</b>", s["cell"]) for c in CHANGE_LABELS]
    values = [Paragraph(str(summary.get(c, 0)), s["cell"]) for c in CHANGE_LABELS]
    table = Table([header, values], colWidths=[29 * mm] * 6)
    table.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, RULE), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f8fafc"))]))
    story.append(table)

    story.append(Paragraph("Details", s["h2"]))
    rows = [[Paragraph(f"<b>{esc(h)}</b>", s["cell"]) for h in ("Check", "Before", "After", "Change")]]
    for entry in payload.get("entries", []):
        if entry["change"] == "unchanged":
            continue
        label = entry["title"] + (f" ({entry['subject']})" if entry.get("subject") else "")

        def status(prefix, entry=entry):
            st = entry.get(f"{prefix}_status")
            if st is None:
                return "Not seen"
            sev = entry.get(f"{prefix}_severity")
            text = STATUS_LABELS.get(st, st)
            return f"{text} ({sev})" if st in ("fail", "warn") and sev else text

        rows.append(
            [
                Paragraph(esc(label), s["cell"]),
                Paragraph(esc(status("base")), s["cell"]),
                Paragraph(esc(status("target")), s["cell"]),
                Paragraph(f"<b>{esc(CHANGE_LABELS.get(entry['change'], entry['change']))}</b>", s["cell"]),
            ]
        )
    if len(rows) == 1:
        story.append(Paragraph("No differences between the two assessments.", s["body"]))
    else:
        details = Table(rows, colWidths=[70 * mm, 35 * mm, 35 * mm, None], repeatRows=1)
        details.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.25, RULE)]))
        story.append(details)

    story.append(Paragraph("Limitations and disclaimer", s["h2"]))
    story += _bullets(LIMITATIONS, s)
    doc.build(story, onFirstPage=_footer(generated), onLaterPages=_footer(generated))
    return buffer.getvalue()
