# Email Risk Analyzer

A Python command-line project that inspects email headers and body text for common phishing indicators and creates an audit report in PDF, CSV, and JSON formats.

## Included
- `email_analyzer.py` — completed analyzer and report generator.
- `sample_emails/` — ten fictional training messages (six intentionally suspicious, four benign).
- `reports/phishing_analysis_report.pdf` — sample analysis report generated from the ten samples.
- `reports/analysis.csv` and `reports/analysis.json` — machine-readable results.
- `tests/` — basic automated checks.
- `GUIDE.md` — SPF, DKIM, DMARC, spoofing, and phishing patterns.
- `START-HERE.txt` — quick start and submission checklist.

## Requirements
- Python 3.9+
- `reportlab` (for PDF generation)

Install:
```bash
python -m pip install -r requirements.txt
```

## Run
Analyze all sample messages:
```bash
python email_analyzer.py sample_emails --out reports
```

Analyze one message:
```bash
python email_analyzer.py sample_emails/01_fake_paypal.eml --out reports
```

The script prints a risk score and verdict for each message, then writes:
- `analysis.json`
- `analysis.csv`
- `phishing_analysis_report.pdf`

## Score interpretation
- 0–24: LOWER RISK
- 25–49: SUSPICIOUS
- 50–100: HIGH RISK

The score is a heuristic prioritization aid. It is not a probability and cannot prove that a message is safe or malicious.

## Tests
```bash
python -m unittest discover -s tests -v
```

## Safe handling
Use only synthetic messages or emails you are authorized to inspect. Do not click suspicious links. Do not upload confidential emails to public scanning services without authorization. Treat authentication headers as trustworthy only when added by your own receiving mail system.
