#!/usr/bin/env python3
"""
Email Risk Analyzer
Scans .eml files or plain-text email files for common phishing indicators.
This is a heuristic triage aid, not a substitute for mail-gateway analysis.
"""
from __future__ import annotations
import argparse
import csv
import html
import json
import re
from dataclasses import asdict, dataclass
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

URL_RE = re.compile(r"""(?i)\b(?:https?://|www\.)[^\s<>"')\]]+""")
URGENT_TERMS = (
    "urgent", "immediately", "within 24 hours", "act now", "verify your account",
    "account suspended", "password expires", "final warning", "payment overdue",
    "wire transfer", "gift card", "limited time", "avoid termination",
)
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly", "cutt.ly", "rb.gy"}
BRAND_DOMAINS = {
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com", "microsoftonline.com", "live.com"},
    "google": {"google.com", "googlemail.com"},
    "amazon": {"amazon.com", "amazon.in"},
    "apple": {"apple.com", "icloud.com"},
    "bank": set(),
}

@dataclass
class Finding:
    severity: str
    points: int
    message: str

@dataclass
class Analysis:
    file: str
    subject: str
    sender: str
    reply_to: str
    risk_score: int
    verdict: str
    findings: list[Finding]
    urls: list[str]
    authentication: dict[str, str]

    def to_dict(self):
        result = asdict(self)
        return result

def _domain(address: str) -> str:
    _, parsed = parseaddr(address or "")
    if "@" not in parsed:
        return ""
    return parsed.rsplit("@", 1)[-1].strip(" >.").lower()

def _extract_body(msg) -> str:
    if msg.is_multipart():
        parts = []
        for part in msg.walk():
            if part.get_content_type() == "text/plain" and not part.get_filename():
                try:
                    parts.append(part.get_content())
                except Exception:
                    payload = part.get_payload(decode=True) or b""
                    parts.append(payload.decode(part.get_content_charset() or "utf-8", "replace"))
        return "\n".join(str(p) for p in parts)
    try:
        content = msg.get_content()
        return content if isinstance(content, str) else str(content)
    except Exception:
        payload = msg.get_payload(decode=True) or b""
        return payload.decode(msg.get_content_charset() or "utf-8", "replace")

def parse_email(path: Path):
    raw = path.read_bytes()
    if path.suffix.lower() == ".eml" or b"\nFrom:" in raw or raw.startswith(b"From:"):
        msg = BytesParser(policy=policy.default).parsebytes(raw)
        headers = {k.lower(): str(v) for k, v in msg.items()}
        body = _extract_body(msg)
        return headers, body
    text = raw.decode("utf-8", "replace")
    head, sep, body = text.partition("\n\n")
    headers = {}
    if sep:
        for line in head.splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip().lower()] = value.strip()
        return headers, body
    return {}, text

def auth_results(headers: dict[str, str]) -> dict[str, str]:
    combined = " ".join(headers.get(k, "") for k in ("authentication-results", "received-spf"))
    results = {}
    for key in ("spf", "dkim", "dmarc"):
        match = re.search(r"\b" + key + r"\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)", combined, re.I)
        results[key] = match.group(1).lower() if match else "not stated"
    return results

def analyze_file(path: Path) -> Analysis:
    headers, body = parse_email(path)
    subject = headers.get("subject", "(no subject)")
    sender = headers.get("from", "")
    reply_to = headers.get("reply-to", "")
    findings: list[Finding] = []
    score = 0

    def add(points, severity, message):
        nonlocal score
        score += points
        findings.append(Finding(severity, points, message))

    from_domain = _domain(sender)
    reply_domain = _domain(reply_to)
    return_path_domain = _domain(headers.get("return-path", ""))
    if not sender:
        add(12, "medium", "Missing From header.")
    if reply_to and from_domain and reply_domain and reply_domain != from_domain:
        add(22, "high", f"Reply-To domain ({reply_domain}) differs from From domain ({from_domain}).")
    if return_path_domain and from_domain and return_path_domain != from_domain:
        add(12, "medium", f"Return-Path domain ({return_path_domain}) differs from From domain ({from_domain}).")

    auth = auth_results(headers)
    for key, label in (("spf", "SPF"), ("dkim", "DKIM"), ("dmarc", "DMARC")):
        if auth[key] in ("fail", "softfail", "permerror"):
            add(18 if key == "dmarc" else 14, "high", f"{label} authentication reports {auth[key]}.")
    # Authentication headers are often absent from exported messages; absence is not treated as failure.
    if any(v == "pass" for v in auth.values()):
        findings.append(Finding("info", 0, "At least one email authentication check reports pass."))

    urls = URL_RE.findall(body)
    clean_urls = [u.rstrip(".,;:!?") for u in urls]
    for url in clean_urls:
        candidate = url if url.lower().startswith(("http://", "https://")) else "http://" + url
        host = (urlparse(candidate).hostname or "").lower()
        if host in SHORTENERS:
            add(12, "medium", f"URL shortener used: {host}. Destination is obscured.")
        if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host):
            add(20, "high", f"Link uses a raw IP address ({host}) instead of a domain.")
        if host.startswith("xn--") or ".xn--" in host:
            add(18, "high", f"Internationalized/punycode domain found: {host}. Check for lookalike characters.")
        if host.count("-") >= 3:
            add(8, "medium", f"Unusually hyphenated link domain: {host}.")
        # Brand impersonation: brand name in host but not the brand's known domain.
        for brand, domains in BRAND_DOMAINS.items():
            if brand in host and domains and not any(host == d or host.endswith("." + d) for d in domains):
                add(18, "high", f"Link domain contains '{brand}' but is not an official {brand} domain: {host}.")
                break

    lower_body = (subject + "\n" + body).lower()
    urgent_hits = sorted({term for term in URGENT_TERMS if term in lower_body})
    if urgent_hits:
        add(min(18, 6 + 3 * (len(urgent_hits) - 1)), "medium", "Pressure/urgency language: " + ", ".join(urgent_hits[:5]) + ".")
    if re.search(r"\b(password|one[- ]time code|otp|social security|bank details|card number)\b", lower_body) and re.search(r"\b(reply|send|confirm|verify|enter|click)\b", lower_body):
        add(16, "high", "Message appears to request credentials, codes, or sensitive financial/personal data.")
    if re.search(r"\b(invoice|payment|payroll|bank account)\b", lower_body) and re.search(r"\b(change|updated|new account|transfer|wire)\b", lower_body):
        add(12, "medium", "Payment or account-change language may indicate business email compromise.")

    # Cap score so repeated indicators cannot exceed 100.
    score = min(score, 100)
    verdict = "HIGH RISK" if score >= 50 else "SUSPICIOUS" if score >= 25 else "LOWER RISK"
    if not findings:
        findings.append(Finding("info", 0, "No configured indicators were detected; this does not prove the email is safe."))
    return Analysis(path.name, subject, sender, reply_to, score, verdict, findings, clean_urls, auth)

def analyze_directory(folder: Path) -> list[Analysis]:
    files = sorted(p for p in folder.iterdir() if p.is_file() and p.suffix.lower() in {".eml", ".txt"})
    return [analyze_file(p) for p in files]

def write_csv(results: Iterable[Analysis], destination: Path):
    with destination.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["file", "subject", "sender", "risk_score", "verdict", "findings"])
        writer.writeheader()
        for item in results:
            writer.writerow({"file": item.file, "subject": item.subject, "sender": item.sender,
                             "risk_score": item.risk_score, "verdict": item.verdict,
                             "findings": " | ".join(x.message for x in item.findings)})

def write_json(results: Iterable[Analysis], destination: Path):
    destination.write_text(json.dumps([r.to_dict() for r in results], indent=2), encoding="utf-8")

def write_pdf(results: list[Analysis], destination: Path, title="Email Security Audit Report"):
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import mm
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="SmallCell", parent=styles["BodyText"], fontSize=8, leading=10))
    styles.add(ParagraphStyle(name="ReportTitle", parent=styles["Title"], alignment=1, textColor=colors.HexColor("#25245b")))
    doc = SimpleDocTemplate(str(destination), pagesize=A4, rightMargin=16*mm, leftMargin=16*mm, topMargin=15*mm, bottomMargin=15*mm)
    story = [Paragraph(title, styles["ReportTitle"]), Spacer(1, 5*mm),
             Paragraph("Purpose: identify common phishing, spoofing, authentication, and social-engineering indicators. Scores are heuristic triage signals, not a definitive verdict.", styles["BodyText"]),
             Spacer(1, 4*mm)]
    counts = {"HIGH RISK": 0, "SUSPICIOUS": 0, "LOWER RISK": 0}
    for r in results: counts[r.verdict] += 1
    story.append(Paragraph(f"Messages reviewed: <b>{len(results)}</b> &nbsp;&nbsp; High risk: <b>{counts['HIGH RISK']}</b> &nbsp;&nbsp; Suspicious: <b>{counts['SUSPICIOUS']}</b> &nbsp;&nbsp; Lower risk: <b>{counts['LOWER RISK']}</b>", styles["BodyText"]))
    story.append(Spacer(1, 4*mm))
    data = [["File", "Risk", "Verdict", "Subject"]]
    for r in results:
        data.append([r.file, str(r.risk_score), r.verdict, Paragraph(html.escape(r.subject), styles["SmallCell"])])
    table = Table(data, colWidths=[42*mm, 16*mm, 30*mm, 90*mm], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#25245b")),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"),
        ("FONTSIZE", (0,0), (-1,-1), 8),
        ("GRID", (0,0), (-1,-1), .35, colors.HexColor("#ccccdd")),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
        ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.white, colors.HexColor("#f4f3fb")]),
        ("ALIGN", (1,1), (1,-1), "CENTER"),
    ]))
    story += [table, Spacer(1, 6*mm)]
    for r in results:
        story.append(Paragraph(f"<b>{html.escape(r.file)} — {r.risk_score}/100 ({r.verdict})</b>", styles["Heading3"]))
        story.append(Paragraph(f"Subject: {html.escape(r.subject)}<br/>From: {html.escape(r.sender or '(missing)')}<br/>Reply-To: {html.escape(r.reply_to or '(not set)')}", styles["SmallCell"]))
        story.append(Paragraph("Authentication: " + html.escape(", ".join(f"{k.upper()}={v}" for k,v in r.authentication.items())), styles["SmallCell"]))
        for finding in r.findings:
            story.append(Paragraph(f"• [{finding.severity.upper()} +{finding.points}] {html.escape(finding.message)}", styles["SmallCell"]))
        if r.urls:
            story.append(Paragraph("URLs: " + html.escape(", ".join(r.urls)), styles["SmallCell"]))
        story.append(Spacer(1, 3*mm))
    story += [Spacer(1, 3*mm), Paragraph("<b>Limitations and recommended checks</b>", styles["Heading2"]),
              Paragraph("A missing SPF/DKIM/DMARC result in an exported email is marked 'not stated', not failed. Authentication results can be forged in an untrusted message; trust only results added by your receiving mail provider. This analyzer does not resolve URLs, inspect attachments, verify DNS, validate TLS, or query threat-intelligence services. Review the original message in the mail system, inspect link destinations safely, and confirm unusual payment or credential requests through a known independent channel.", styles["BodyText"])]
    doc.build(story)

def main():
    parser = argparse.ArgumentParser(description="Scan .eml/.txt emails for phishing indicators.")
    parser.add_argument("input", help="Path to an .eml/.txt file or a directory of messages")
    parser.add_argument("--out", default="reports", help="Output directory (default: reports)")
    args = parser.parse_args()
    source = Path(args.input)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    results = [analyze_file(source)] if source.is_file() else analyze_directory(source)
    if not results:
        parser.error("No .eml or .txt files found.")
    write_json(results, out / "analysis.json")
    write_csv(results, out / "analysis.csv")
    write_pdf(results, out / "phishing_analysis_report.pdf")
    for r in results:
        print(f"{r.file}: {r.risk_score}/100 — {r.verdict}")
    print(f"Reports saved in: {out.resolve()}")

if __name__ == "__main__":
    main()
