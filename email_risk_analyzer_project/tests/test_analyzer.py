import sys
import unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from email_analyzer import analyze_file, analyze_directory

class AnalyzerTests(unittest.TestCase):
    def test_sample_count(self):
        self.assertEqual(len(analyze_directory(ROOT / "sample_emails")), 10)

    def test_fake_paypal_is_flagged(self):
        result = analyze_file(ROOT / "sample_emails" / "01_fake_paypal.eml")
        self.assertGreaterEqual(result.risk_score, 25)
        self.assertIn(result.verdict, {"SUSPICIOUS", "HIGH RISK"})

    def test_legitimate_sample_lower_risk(self):
        result = analyze_file(ROOT / "sample_emails" / "07_real_meeting.eml")
        self.assertEqual(result.verdict, "LOWER RISK")

if __name__ == "__main__":
    unittest.main()
