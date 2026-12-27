"""Tests for immediate triage engine and hardened local Flask web application."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from soc_shield.triage import analyze_immediate
from soc_shield.web import create_app

STRONG_PW = "CorrectHorse!BatteryStaple99"


class TestImmediateTriage(unittest.TestCase):
    def test_triage_wazuh_opensearch_envelope(self) -> None:
        payload = {
            "hits": {
                "hits": [
                    {
                        "_source": {
                            "@timestamp": "2026-12-26T15:00:00Z",
                            "rule": {
                                "id": "5712",
                                "level": 12,
                                "description": "SSHD brute force trying to get access",
                                "mitre": {"id": ["T1110"], "tactic": ["Credential Access"]},
                            },
                            "agent": {"id": "001", "name": "SRV-CORE-01"},
                            "data": {"srcip": "8.8.4.4", "srcuser": "admin_test"},
                            "full_log": "Failed password for admin_test from 8.8.4.4; possible NIF exposure",
                        }
                    },
                    {
                        "_source": {
                            "@timestamp": "2026-12-26T15:01:00Z",
                            "rule": {"id": "99001", "level": 14, "description": "Mimikatz detected"},
                            "agent": {"id": "001", "name": "SRV-CORE-01"},
                            "data": {"srcip": "8.8.4.4", "srcuser": "admin_test"},
                            "full_log": "sekurlsa::logonpasswords executed on lsass",
                        }
                    },
                ]
            }
        }
        res = analyze_immediate(json.dumps(payload))
        self.assertEqual(res.format_detected, "json")
        self.assertEqual(res.event_count, 2)
        self.assertEqual(res.severity, "CRITICAL")
        self.assertGreaterEqual(res.risk_score, 75)
        mitre_ids = {m["id"] for m in res.mitre_techniques}
        self.assertIn("T1110", mitre_ids)
        self.assertIn("T1003", mitre_ids)
        self.assertEqual(res.top_agents[0]["value"], "SRV-CORE-01")
        self.assertIn("title: SOC-Shield Candidate Detection", res.sigma_draft)
        self.assertTrue(any("NIS2" in f for f in res.compliance_flags))
        self.assertTrue(any("RGPD" in f for f in res.compliance_flags))

    def test_triage_raw_text_low_severity(self) -> None:
        res = analyze_immediate("2026-12-26 info service started normally\n")
        self.assertEqual(res.format_detected, "text")
        self.assertEqual(res.severity, "LOW")
        self.assertLess(res.risk_score, 25)


class TestWebApplication(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base_dir = Path(self.tmp.name)
        self.app = create_app(base_dir=self.base_dir)
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _get_csrf(self) -> str:
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        # Verify strict OWASP security headers
        self.assertIn("default-src 'self'", resp.headers.get("Content-Security-Policy", ""))
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(resp.headers.get("Referrer-Policy"), "no-referrer")
        self.assertEqual(resp.headers.get("Cache-Control"), "no-store")
        with self.client.session_transaction() as sess:
            return str(sess["csrf_token"])

    def test_health_and_csrf_enforcement(self) -> None:
        r_health = self.client.get("/api/health")
        self.assertEqual(r_health.status_code, 200)
        self.assertEqual(r_health.get_json()["mode"], "local-offline")

        # POST without CSRF token MUST fail with 403
        r_no_csrf = self.client.post("/api/triage", json={"text": "test log"})
        self.assertEqual(r_no_csrf.status_code, 403)

    def test_full_api_workflow(self) -> None:
        csrf = self._get_csrf()
        headers = {"X-CSRF-Token": csrf}

        raw_alert = json.dumps({
            "rule": {"id": "5712", "level": 12, "description": "SSHD brute force"},
            "agent": {"name": "SRV-PROD-WEB01"},
            "data": {"srcip": "1.1.1.1", "srcuser": "operador1", "password": "SuperSecretValue123"},
            "full_log": "Failed password for operador1 from 1.1.1.1",
        })

        # 1. Immediate triage
        r_tri = self.client.post("/api/triage", headers=headers, json={"text": raw_alert, "format": "auto"})
        self.assertEqual(r_tri.status_code, 200)
        tri = r_tri.get_json()
        self.assertIn(tri["severity"], ("HIGH", "CRITICAL"))

        # 2. Sanitize & inspect (strict)
        r_san = self.client.post(
            "/api/sanitize",
            headers=headers,
            json={
                "case_id": "WEB-CASE-01",
                "password": STRONG_PW,
                "text": raw_alert,
                "format": "auto",
                "strict": True,
                "custom_terms": "ORG-ALPHA",
            },
        )
        self.assertEqual(r_san.status_code, 200, r_san.get_data(as_text=True))
        san_data = r_san.get_json()
        san_text = san_data["sanitized_text"]
        self.assertNotIn("SRV-PROD-WEB01", san_text)
        self.assertNotIn("SuperSecretValue123", san_text)
        self.assertNotIn("1.1.1.1", san_text)
        self.assertTrue(san_data["inspection"]["passed"])

        # 3. Rehydrate offline
        r_reh = self.client.post(
            "/api/rehydrate",
            headers=headers,
            json={"case_id": "WEB-CASE-01", "password": STRONG_PW, "text": san_text, "format": "json"},
        )
        self.assertEqual(r_reh.status_code, 200)
        reh_text = r_reh.get_json()["restored_text"]
        self.assertIn("1.1.1.1", reh_text)
        self.assertIn("operador1", reh_text)
        self.assertNotIn("SuperSecretValue123", reh_text)

        # 4. List cases & verify audit chain
        r_cases = self.client.get("/api/cases")
        self.assertEqual(r_cases.status_code, 200)
        self.assertEqual(r_cases.get_json()["cases"][0]["case_id"], "WEB-CASE-01")

        r_aud = self.client.get("/api/audit/verify")
        self.assertEqual(r_aud.status_code, 200)
        self.assertTrue(r_aud.get_json()["valid"])

        # 5. Purge case
        r_prg = self.client.post(
            "/api/cases/purge", headers=headers, json={"case_id": "WEB-CASE-01", "confirm": True}
        )
        self.assertEqual(r_prg.status_code, 200)

    def test_cli_triage_human_readable(self) -> None:
        import subprocess
        sample = PROJECT_ROOT / "samples" / "demo_wazuh_alert.json"
        res = subprocess.run(
            [sys.executable, "-m", "soc_shield.cli", "triage", "--in", str(sample), "--sigma"],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("TRIAGEM IMEDIATA", res.stdout)
        self.assertIn("MITRE ATT&CK:", res.stdout)
        self.assertIn("T1110", res.stdout)
        self.assertIn("T1059.001", res.stdout)
        self.assertIn("[SIGMA DRAFT]", res.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
