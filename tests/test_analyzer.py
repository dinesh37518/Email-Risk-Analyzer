"""Unit tests for the rule-based Email Risk Analyzer."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

# Ensure main.py can be imported regardless of working directory.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import main as analyzer  # noqa: E402


def make_email(
    subject: str = "Test Subject",
    body: str = "Hello, this is a routine message.",
    sender: str = "sender@example.com",
    email_id: str = "T001",
    expected_label: str = "Safe",
) -> analyzer.EmailRecord:
    """Helper to construct an EmailRecord for concise test cases."""
    return analyzer.EmailRecord(
        email_id=email_id,
        sender=sender,
        subject=subject,
        body=body,
        expected_label=expected_label,
    )


class TestDetectionRules(unittest.TestCase):
    """Tests for individual phishing indicator detectors."""

    def test_urgent_phrase_detection(self) -> None:
        text = "Urgent notice: act now or your account will be suspended within 24 hours. Respond immediately."
        matches = analyzer.detect_urgent_language(text)
        self.assertIn("urgent", matches)
        self.assertIn("act now", matches)
        self.assertIn("account will be suspended", matches)
        self.assertIn("within 24 hours", matches)
        self.assertIn("immediately", matches)

    def test_no_false_urgency_in_normal_text(self) -> None:
        text = "Friendly reminder about our project meeting next Tuesday at 2 PM."
        self.assertEqual(analyzer.detect_urgent_language(text), [])

    def test_sensitive_info_request_detection(self) -> None:
        text = "Please verify your password, share your OTP, and submit bank details including your card details."
        matches = analyzer.detect_sensitive_info_requests(text)
        self.assertTrue(any("password" in m for m in matches))
        self.assertTrue(any("otp" in m for m in matches))
        self.assertTrue(any("bank details" in m for m in matches))
        self.assertTrue(any("card details" in m for m in matches))

    def test_negated_security_reminder_not_flagged(self) -> None:
        text = "Security tip: Never share your password with anyone."
        self.assertEqual(analyzer.detect_sensitive_info_requests(text), [])

    def test_url_extraction_with_regex(self) -> None:
        text = (
            "Visit https://docs.example.com/guide, check http://paypa1.com/verify. "
            "Also see www.example.org/help!"
        )
        urls = analyzer.extract_urls(text)
        self.assertEqual(
            urls,
            [
                "https://docs.example.com/guide",
                "http://paypa1.com/verify",
                "www.example.org/help",
            ],
        )

    def test_shortened_url_detection(self) -> None:
        self.assertTrue(analyzer.is_shortened_domain("bit.ly"))
        self.assertTrue(analyzer.is_shortened_domain("tinyurl.com"))
        self.assertFalse(analyzer.is_shortened_domain("docs.example.com"))

    def test_raw_ip_url_detection(self) -> None:
        self.assertTrue(analyzer.is_raw_ipv4_host("192.0.2.45"))
        self.assertTrue(analyzer.is_raw_ipv4_host("203.0.113.10"))
        self.assertFalse(analyzer.is_raw_ipv4_host("999.999.999.999"))
        self.assertFalse(analyzer.is_raw_ipv4_host("intranet.example.com"))

    def test_lookalike_brand_domain_detection(self) -> None:
        # Lookalikes / typosquatting / hyphen stuffing
        self.assertEqual(analyzer.detect_lookalike_brand("paypa1.com"), "paypal.com")
        self.assertEqual(analyzer.detect_lookalike_brand("payapl.com"), "paypal.com")
        self.assertEqual(analyzer.detect_lookalike_brand("g00gle.com"), "google.com")
        self.assertEqual(analyzer.detect_lookalike_brand("paypal-verify.example"), "paypal.com")

        # Legitimate official domains and unrelated fictional domains should pass
        self.assertIsNone(analyzer.detect_lookalike_brand("paypal.com"))
        self.assertIsNone(analyzer.detect_lookalike_brand("secure.paypal.com"))
        self.assertIsNone(analyzer.detect_lookalike_brand("example.com"))
        self.assertIsNone(analyzer.detect_lookalike_brand("intranet.example.com"))

    def test_attachment_detection(self) -> None:
        text = "Please inspect setup.exe, alert.scr, run.bat, bundle.zip, and summary.pdf."
        suspicious, other = analyzer.extract_attachments(text, [])
        self.assertEqual(suspicious, ["setup.exe", "alert.scr", "run.bat", "bundle.zip"])
        self.assertEqual(other, ["summary.pdf"])


class TestRiskScoringAndClassification(unittest.TestCase):
    """Tests for risk score accumulation, labels, and invariants."""

    def test_risk_label_thresholds(self) -> None:
        self.assertEqual(analyzer.assign_risk_level(0), "Low")
        self.assertEqual(analyzer.assign_risk_level(2), "Low")
        self.assertEqual(analyzer.assign_risk_level(3), "Medium")
        self.assertEqual(analyzer.assign_risk_level(5), "Medium")
        self.assertEqual(analyzer.assign_risk_level(6), "High")
        self.assertEqual(analyzer.assign_risk_level(12), "High")

    def test_risk_score_calculation(self) -> None:
        email = make_email(
            sender="alerts@paypa1.com",
            subject="Urgent Verification",
            body="Act now and verify your password at http://paypa1.com/verify",
            expected_label="Suspicious",
        )
        result = analyzer.analyze_email(email)
        expected_score = (
            analyzer.SCORE_WEIGHTS["urgent_language"]
            + analyzer.SCORE_WEIGHTS["sensitive_info_request"]
            + analyzer.SCORE_WEIGHTS["lookalike_domain"]
        )
        self.assertEqual(result.score, expected_score)
        self.assertEqual(result.risk_level, "High")
        self.assertEqual(result.predicted_label, "Suspicious")
        self.assertGreaterEqual(len(result.findings), 2)

    def test_safe_email_with_link_and_pdf_not_flagged_high(self) -> None:
        email = make_email(
            subject="Weekly Notes",
            body="Read our notes at https://docs.example.com/notes and check agenda.pdf.",
            expected_label="Safe",
        )
        result = analyzer.analyze_email(email)
        self.assertEqual(result.score, 0)
        self.assertEqual(result.risk_level, "Low")
        self.assertNotEqual(result.risk_level, "High")
        self.assertTrue(any("legitimate" in note.lower() for note in result.notes))

    def test_high_risk_sample_emails_have_at_least_two_reasons(self) -> None:
        csv_path = PROJECT_ROOT / "email_samples.csv"
        emails, warnings = analyzer.load_emails_from_csv(csv_path)
        self.assertEqual(warnings, [])
        self.assertEqual(len(emails), 10)

        safe_count = sum(1 for e in emails if e.expected_label == "Safe")
        suspicious_count = sum(1 for e in emails if e.expected_label == "Suspicious")
        self.assertEqual(safe_count, 5)
        self.assertEqual(suspicious_count, 5)

        high_risk_results = []
        for email in emails:
            result = analyzer.analyze_email(email)
            if email.expected_label == "Safe":
                self.assertNotEqual(
                    result.risk_level,
                    "High",
                    f"Safe email {email.email_id} should not be classified as High risk.",
                )
            if result.risk_level == "High":
                high_risk_results.append(result)
                self.assertGreaterEqual(
                    len(result.findings),
                    2,
                    f"High-risk email {email.email_id} must list at least two reasons.",
                )

        self.assertGreater(len(high_risk_results), 0)

    def test_graceful_csv_error_handling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)

            # Missing file
            with self.assertRaises(FileNotFoundError):
                analyzer.load_emails_from_csv(tmp_path / "does_not_exist.csv")

            # Missing required column
            bad_header = tmp_path / "bad_header.csv"
            bad_header.write_text("id,subject\nE1,Hello\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                analyzer.load_emails_from_csv(bad_header)

            # Valid header with one bad row and one valid row
            mixed = tmp_path / "mixed.csv"
            mixed.write_text(
                "email_id,sender,subject,body,expected_label\n"
                "E1,a@example.com,Hello,Valid body text,Safe\n"
                "E2,b@example.com,Bad Label,Some text,Unknown\n",
                encoding="utf-8",
            )
            emails, warnings = analyzer.load_emails_from_csv(mixed)
            self.assertEqual(len(emails), 1)
            self.assertEqual(len(warnings), 1)


if __name__ == "__main__":
    unittest.main()
