import json
import unittest

from analysis.vulnerability_assessment import assess_cryptographic_vulnerabilities
from reports.report_generator import (
    generate_html_report,
    generate_json_report,
    generate_pdf_report,
)


class AssessmentReportTests(unittest.TestCase):
    def setUp(self):
        config = {
            "primary_ip": "192.0.2.10",
            "negotiated": {
                "negotiated_version": "TLSv1.2",
                "cipher_name": "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
            },
            "version_matrix": [
                {"version": "TLS 1.0", "supported": True, "status": "Supported"},
                {"version": "TLS 1.3", "supported": True, "status": "Supported"},
            ],
        }
        handshake = {
            "success": True,
            "server_hello": {
                "server_random_hex": (b"A" * 32).hex(),
                "extensions": [{"type_id": 51}],
            },
        }
        self.assessment = assess_cryptographic_vulnerabilities(
            config,
            handshake,
            {},
            {},
            {},
            {"encryption_mode": "CBC (Legacy Non-AEAD)", "key_length_bits": 128},
        )
        self.bundle = {
            "meta": {"hostname": "example.test", "port": 443, "timestamp_utc": "2026-01-01T00:00:00Z"},
            "module1_config": config,
            "module2_handshake": handshake,
            "module3_certificate": {},
            "module4_key_exchange": {},
            "module5_behavior": {},
            "intelligence_findings": [],
            "cryptographic_assessment": self.assessment,
        }

    def test_json_preserves_complete_assessment(self):
        parsed = json.loads(generate_json_report(self.bundle))
        finding = parsed["cryptographic_assessment"]["findings"][0]
        self.assertIn("rule_condition", finding)
        self.assertIn("evidence", finding)
        self.assertIn("cryptographic_attack_surface", parsed["cryptographic_assessment"])
        self.assertIn("coverage", parsed["cryptographic_assessment"])

    def test_html_includes_assessment_evidence_and_attack_surface(self):
        report = generate_html_report(self.bundle)
        self.assertIn("Cryptographic Vulnerability Assessment", report)
        self.assertIn("Observed parameter", report)
        self.assertIn("At least one version-matrix entry", report)
        self.assertIn("Cryptographic Attack Surface Analysis", report)
        self.assertIn("Assessment Coverage and Unknowns", report)

    def test_pdf_generation_includes_assessment_section(self):
        report = generate_pdf_report(self.bundle)
        self.assertTrue(report.startswith(b"%PDF"))
        self.assertGreater(len(report), 1000)


if __name__ == "__main__":
    unittest.main()
