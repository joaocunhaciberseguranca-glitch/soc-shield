"""Comprehensive unit, security, crypto, compliance, and CLI tests for soc-shield."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from soc_shield.audit import append_audit_event, verify_audit_chain
from soc_shield.inspector import inspect_text
from soc_shield.json_mode import (
    detect_json_format,
    rehydrate_json_text,
    sanitize_json_text,
)
from soc_shield.patterns import is_valid_iban, is_valid_pt_nif
from soc_shield.sanitizer import Sanitizer, rehydrate_text
from soc_shield.vault import (
    VaultAuthError,
    VaultData,
    VaultValidationError,
    list_cases,
    load_vault,
    purge_case,
    save_vault,
    validate_case_id,
    vault_path_for,
)

# Synthetic test fixtures ONLY (never real secrets or real personal data).
SYNTHETIC_PRIV_KEY = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA0123456789abcdef0123456789abcdef\n"
    "-----END RSA PRIVATE KEY-----"
)
SYNTHETIC_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3QifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
SYNTHETIC_AWS_KEY = "AKIA" + "0123456789ABCDEF"
SYNTHETIC_GH_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5"
SYNTHETIC_SHA256 = "a" * 64
SYNTHETIC_SHA1 = "b" * 40
SYNTHETIC_MD5 = "c" * 32
STRONG_PW = "CorrectHorse!BatteryStaple99"


def _make_valid_pt_nif(first_eight: str) -> str:
    total = sum(int(first_eight[i]) * (9 - i) for i in range(8))
    rem = total % 11
    check = 0 if rem < 2 else 11 - rem
    return first_eight + str(check)


SYNTHETIC_NIF = _make_valid_pt_nif("21234567")
SYNTHETIC_IBAN = "PT50000201231234567890154"  # Valid mod-97 synthetic PT IBAN format


class TestPatternsValidation(unittest.TestCase):
    def test_pt_nif_validation(self) -> None:
        self.assertTrue(is_valid_pt_nif(SYNTHETIC_NIF))
        bad_digit = "0" if SYNTHETIC_NIF[-1] != "0" else "1"
        self.assertFalse(is_valid_pt_nif(SYNTHETIC_NIF[:-1] + bad_digit))
        self.assertFalse(is_valid_pt_nif("012345678"))  # invalid first digit
        self.assertFalse(is_valid_pt_nif("12345"))

    def test_iban_validation(self) -> None:
        self.assertTrue(is_valid_iban(SYNTHETIC_IBAN))
        self.assertTrue(is_valid_iban("PT50 0002 0123 1234 5678 9015 4"))
        self.assertFalse(is_valid_iban("PT50000201231234567890155"))
        self.assertFalse(is_valid_iban("NOTANIBAN"))


class TestVaultSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base_dir = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_case_id_blocks_path_traversal(self) -> None:
        for bad in ("../escape", "..\\escape", "a/b", "case with space", "", ".hidden", "x" * 65):
            with self.assertRaises(VaultValidationError, msg=f"Should reject {bad!r}"):
                validate_case_id(bad)
        self.assertEqual(validate_case_id("INC-2026_001"), "INC-2026_001")

    def test_weak_password_rejected(self) -> None:
        v = VaultData.new("case-weak")
        with self.assertRaises(VaultValidationError):
            save_vault(v, "short123", self.base_dir)

    def test_roundtrip_and_wrong_password(self) -> None:
        v = VaultData.new("case-001")
        v.register("198.18.0.10", "10.255.0.1")
        path = save_vault(v, STRONG_PW, self.base_dir)
        self.assertTrue(path.exists())

        # Plaintext value must NEVER appear in encrypted file on disk
        raw_disk = path.read_text(encoding="utf-8")
        self.assertNotIn("198.18.0.10", raw_disk)
        self.assertNotIn("10.255.0.1", raw_disk)

        loaded = load_vault("case-001", STRONG_PW, self.base_dir)
        self.assertEqual(loaded.reverse_map["10.255.0.1"], "198.18.0.10")

        with self.assertRaises(VaultAuthError):
            load_vault("case-001", "WrongPassword!123456", self.base_dir)

    def test_aad_prevents_vault_swapping(self) -> None:
        v = VaultData.new("case-alpha")
        v.register("host-secret", "CUSTOM_TERM_01")
        src = save_vault(v, STRONG_PW, self.base_dir)

        # Copy encrypted file to another case_id filename -> AAD mismatch must fail closed.
        dst = vault_path_for("case-beta", self.base_dir)
        dst.write_bytes(src.read_bytes())

        with self.assertRaises(VaultAuthError):
            load_vault("case-beta", STRONG_PW, self.base_dir)

    def test_retention_expiration_enforced(self) -> None:
        v = VaultData.new("case-exp", retention_days=1)
        v.expires_at = (datetime.now(UTC) - timedelta(seconds=5)).isoformat()
        save_vault(v, STRONG_PW, self.base_dir)

        with self.assertRaises(VaultValidationError):
            load_vault("case-exp", STRONG_PW, self.base_dir)

        # Authorized audit override works explicitly.
        loaded = load_vault("case-exp", STRONG_PW, self.base_dir, allow_expired=True)
        self.assertEqual(loaded.case_id, "case-exp")

    def test_list_and_secure_purge(self) -> None:
        v = VaultData.new("case-purge")
        save_vault(v, STRONG_PW, self.base_dir)
        self.assertEqual(len(list_cases(self.base_dir)), 1)
        self.assertTrue(purge_case("case-purge", self.base_dir))
        self.assertEqual(len(list_cases(self.base_dir)), 0)
        self.assertFalse(purge_case("case-purge", self.base_dir))


class TestSanitizerAndInspector(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.terms_file = Path(self.tmp.name) / "custom_terms.txt"
        self.terms_file.write_text(
            "# Local terms\nServico-Essencial-PT\nSRV-PROD-DC01\nregex:\\bTICKET-[0-9]{4}\\b\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_full_sanitization_and_rehydration(self) -> None:
        raw_log = (
            f"2026-12-26T10:00:00Z host=SRV-PROD-DC01 svc=Servico-Essencial-PT ref=TICKET-4821\n"
            f"src=10.10.20.30 dst=8.8.4.4 ipv6=2606:4700:4700::1111 mac=aa:bb:cc:dd:ee:ff\n"
            f"url=https://portal.instituicao.pt/login?token=supersecret999\n"
            f"user=maria.silva@instituicao.pt path=C:\\Users\\msilva\\Desktop\\report.csv home=/home/jcosta/logs\n"
            f"NIF: {SYNTHETIC_NIF} IBAN={SYNTHETIC_IBAN} tel=+351 912 345 678\n"
            f"sha256={SYNTHETIC_SHA256} sha1={SYNTHETIC_SHA1} md5={SYNTHETIC_MD5}\n"
            f"Authorization: Bearer abcdef1234567890XYZ\n"
            f"password=MyUltraSecretPassword123\n"
            f"aws={SYNTHETIC_AWS_KEY} gh={SYNTHETIC_GH_TOKEN}\n"
            f"jwt={SYNTHETIC_JWT}\n"
            f"{SYNTHETIC_PRIV_KEY}\n"
            f"repeat src=10.10.20.30 dst=8.8.4.4\n"
        )

        vault = VaultData.new("case-full")
        san = Sanitizer(vault, custom_terms_path=self.terms_file)
        clean, stats = san.sanitize_text(raw_log)

        # Ensure ZERO sensitive strings survive in sanitized output
        forbidden_in_output = [
            "SRV-PROD-DC01",
            "Servico-Essencial-PT",
            "TICKET-4821",
            "10.10.20.30",
            "8.8.4.4",
            "2606:4700:4700::1111",
            "aa:bb:cc:dd:ee:ff",
            "portal.instituicao.pt",
            "supersecret999",
            "maria.silva@instituicao.pt",
            "msilva",
            "jcosta",
            SYNTHETIC_NIF,
            SYNTHETIC_IBAN,
            "+351 912 345 678",
            SYNTHETIC_SHA256,
            SYNTHETIC_SHA1,
            SYNTHETIC_MD5,
            "abcdef1234567890XYZ",
            "MyUltraSecretPassword123",
            SYNTHETIC_AWS_KEY,
            SYNTHETIC_GH_TOKEN,
            SYNTHETIC_JWT,
            "PRIVATE KEY",
        ]
        for secret in forbidden_in_output:
            self.assertNotIn(secret, clean, f"Leaked value found in sanitized output: {secret}")

        # Ensure irreversible secrets are NEVER stored in the vault
        vault_blob = json.dumps(vault.to_dict())
        for must_not_be_in_vault in (
            "abcdef1234567890XYZ",
            "MyUltraSecretPassword123",
            SYNTHETIC_AWS_KEY,
            SYNTHETIC_GH_TOKEN,
            SYNTHETIC_JWT,
            "PRIVATE KEY",
        ):
            self.assertNotIn(must_not_be_in_vault, vault_blob)

        self.assertGreaterEqual(stats.redacted_secrets, 5)

        # Determinism check: repeated IP gets the exact same placeholder
        lines = clean.splitlines()
        self.assertIn("10.255.0.", lines[1])
        self.assertIn("203.0.113." if "203.0.113." in lines[1] else "192.0.2.", lines[1])
        self.assertEqual(
            [tok for tok in lines[1].split() if tok.startswith("src=")],
            [tok for tok in lines[-1].split() if tok.startswith("src=")],
        )

        # Pre-flight inspection must PASS on sanitized output
        report = inspect_text(clean, custom_terms_path=self.terms_file)
        self.assertTrue(report.passed, f"Unexpected inspector findings: {report.findings}")

        # Rehydration restores reversible values (secrets stay redacted!)
        restored, count = rehydrate_text(clean, vault)
        self.assertGreater(count, 10)
        self.assertIn("10.10.20.30", restored)
        self.assertIn("8.8.4.4", restored)
        self.assertIn("maria.silva@instituicao.pt", restored)
        self.assertIn(SYNTHETIC_NIF, restored)
        self.assertIn(SYNTHETIC_IBAN, restored)
        self.assertIn("portal.instituicao.pt", restored)
        self.assertNotIn("MyUltraSecretPassword123", restored)
        self.assertIn("<REDACTED_SECRET_", restored)

    def test_inspector_catches_residual_leaks(self) -> None:
        leaky = (
            "Real IP 172.16.5.4 and email admin@public.pt\n"
            f"Leak key {SYNTHETIC_AWS_KEY}\n"
            "Leak custom Servico-Essencial-PT\n"
            "Unknown token zQ9vK2mP7xR4nL8wB6tY3jC5hF1dS0\n"
        )
        report = inspect_text(leaky, custom_terms_path=self.terms_file, strict=True)
        self.assertFalse(report.passed)
        cats = {f.category for f in report.findings}
        self.assertIn("RESIDUAL_IPV4", cats)
        self.assertIn("RESIDUAL_EMAIL", cats)
        self.assertIn("RESIDUAL_SECRET_TOKEN", cats)
        self.assertIn("RESIDUAL_CUSTOM_TERM", cats)
        self.assertIn("HIGH_ENTROPY_TOKEN", cats)

    def test_rehydrate_longest_placeholder_first(self) -> None:
        v = VaultData.new("case-order")
        v.register("alpha", "CUSTOM_TERM_1")
        v.register("omega", "CUSTOM_TERM_10")
        text = "first=CUSTOM_TERM_1 second=CUSTOM_TERM_10"
        restored, count = rehydrate_text(text, v)
        self.assertEqual(count, 2)
        self.assertEqual(restored, "first=alpha second=omega")


class TestAuditChain(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.audit_path = Path(self.tmp.name) / "audit.jsonl"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_audit_chain_verifies_and_detects_tampering(self) -> None:
        append_audit_event(self.audit_path, "sanitize", "case-1", "OK", {"count": 4})
        append_audit_event(self.audit_path, "rehydrate", "case-1", "OK", {"count": 4})
        ok, n, msg = verify_audit_chain(self.audit_path)
        self.assertTrue(ok, msg)
        self.assertEqual(n, 2)

        # Tamper with line 1
        tampered = self.audit_path.read_text(encoding="utf-8").replace('"count":4', '"count":9')
        self.audit_path.write_text(tampered, encoding="utf-8")
        ok2, _n2, msg2 = verify_audit_chain(self.audit_path)
        self.assertFalse(ok2)
        self.assertIn("mismatch", msg2.lower())


class TestStaticZeroNetworkGuarantee(unittest.TestCase):
    def test_no_network_or_subprocess_imports_in_package(self) -> None:
        banned = {
            "socket",
            "ssl",
            "http",
            "urllib",
            "requests",
            "httpx",
            "aiohttp",
            "ftplib",
            "smtplib",
            "telnetlib",
            "subprocess",
            "webbrowser",
        }
        # Note: urllib.parse is pure string parsing (no network). Allowed explicitly.
        pkg_dir = PROJECT_ROOT / "soc_shield"
        for py_file in pkg_dir.glob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(root, banned, f"Banned import {alias.name} in {py_file.name}")
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    if mod == "urllib.parse":
                        continue
                    root = mod.split(".")[0]
                    self.assertNotIn(root, banned, f"Banned import from {mod} in {py_file.name}")


class TestCLIEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "shield_home"
        self.in_log = Path(self.tmp.name) / "incident.log"
        self.san_log = Path(self.tmp.name) / "incident.san.log"
        self.soc_reply = Path(self.tmp.name) / "soc_reply.md"
        self.final_md = Path(self.tmp.name) / "final.md"
        self.in_log.write_text(
            "Alert from 10.20.30.40 contacting 1.1.1.1 via alice@corp.pt password=SecretValue987\n",
            encoding="utf-8",
        )
        self.env = {**os.environ, "SOC_SHIELD_PASSWORD": STRONG_PW}

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "soc_shield.cli", "--home", str(self.home), *args],
            cwd=str(PROJECT_ROOT),
            env=self.env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_full_workflow(self) -> None:
        r1 = self._run(
            "sanitize", "--case", "INC-42", "--in", str(self.in_log),
            "--out", str(self.san_log), "--strict", "--no-confirm",
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)
        san_text = self.san_log.read_text(encoding="utf-8")
        self.assertNotIn("10.20.30.40", san_text)
        self.assertNotIn("SecretValue987", san_text)

        r2 = self._run("inspect", "--in", str(self.san_log), "--json")
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertTrue(json.loads(r2.stdout)["passed"])

        # Simulate SOC team reply referencing placeholders from sanitized log
        self.soc_reply.write_text(f"Analysis of:\n{san_text}", encoding="utf-8")
        r3 = self._run("rehydrate", "--case", "INC-42", "--in", str(self.soc_reply), "--out", str(self.final_md))
        self.assertEqual(r3.returncode, 0, r3.stderr)
        final_text = self.final_md.read_text(encoding="utf-8")
        self.assertIn("10.20.30.40", final_text)
        self.assertIn("alice@corp.pt", final_text)
        self.assertNotIn("SecretValue987", final_text)

        r4 = self._run("list-cases", "--json")
        self.assertEqual(r4.returncode, 0)
        self.assertEqual(json.loads(r4.stdout)[0]["case_id"], "INC-42")

        r5 = self._run("audit-verify")
        self.assertEqual(r5.returncode, 0, r5.stdout)
        self.assertIn("OK", r5.stdout)

        r6 = self._run("purge-case", "--case", "INC-42", "--confirm")
        self.assertEqual(r6.returncode, 0, r6.stdout)


class TestJSONAndNDJSONMode(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "shield_home"
        self.env = {**os.environ, "SOC_SHIELD_PASSWORD": STRONG_PW}

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_wazuh_json_preserves_keys_and_masks_sensitive_fields(self) -> None:
        wazuh_alert = {
            "timestamp": "2026-12-26T15:00:00.000+0000",
            "rule": {"level": 12, "id": "5712", "description": "SSHD brute force"},
            "agent": {"id": "007", "name": "SRV-CORE-DB01"},
            "data": {
                "srcip": "198.51.100.77" if False else "8.8.8.8",
                "dstip": "10.0.10.25",
                "srcuser": "jsilva",
                "password": "SimpleFieldPassword",
                "api_key": "shortkey",
                "nested": {"authorization": "OpaqueTokenValueHere"},
            },
            "full_log": "Failed password for jsilva from 8.8.8.8 port 22 ssh2",
        }
        raw = json.dumps(wazuh_alert)
        self.assertEqual(detect_json_format(raw), "json")

        vault = VaultData.new("case-wazuh")
        san = Sanitizer(vault)
        clean, stats = sanitize_json_text(raw, san, mode="json", pretty=True)

        # Must remain valid JSON with all original Wazuh keys preserved
        parsed = json.loads(clean)
        self.assertEqual(parsed["rule"]["id"], "5712")
        self.assertEqual(parsed["rule"]["level"], 12)
        self.assertTrue(parsed["agent"]["name"].startswith("HOST_"))
        self.assertTrue(parsed["data"]["srcuser"].startswith("USER_"))
        self.assertTrue(parsed["data"]["password"].startswith("<REDACTED_SECRET_"))
        self.assertTrue(parsed["data"]["api_key"].startswith("<REDACTED_SECRET_"))
        self.assertTrue(parsed["data"]["nested"]["authorization"].startswith("<REDACTED_SECRET_"))
        self.assertNotIn("SRV-CORE-DB01", clean)
        self.assertNotIn("SimpleFieldPassword", clean)
        self.assertNotIn("OpaqueTokenValueHere", clean)
        self.assertNotIn("8.8.8.8", clean)
        self.assertNotIn("10.0.10.25", clean)
        self.assertGreaterEqual(stats.redacted_secrets, 3)

        # Secrets must NOT exist inside vault
        vault_blob = json.dumps(vault.to_dict())
        self.assertNotIn("SimpleFieldPassword", vault_blob)
        self.assertNotIn("OpaqueTokenValueHere", vault_blob)
        self.assertNotIn("shortkey", vault_blob)

        # Inspector passes on sanitized JSON
        report = inspect_text(clean)
        self.assertTrue(report.passed, f"Unexpected findings: {report.findings}")

        # Rehydrate keeps valid JSON, restores host/user/IPs, keeps secrets redacted
        restored_str, count = rehydrate_json_text(clean, vault, mode="json")
        self.assertGreaterEqual(count, 4)
        restored = json.loads(restored_str)
        self.assertEqual(restored["agent"]["name"], "srv-core-db01")
        self.assertEqual(restored["data"]["srcuser"], "jsilva")
        self.assertEqual(restored["data"]["srcip"], "8.8.8.8")
        self.assertEqual(restored["data"]["dstip"], "10.0.10.25")
        self.assertTrue(restored["data"]["password"].startswith("<REDACTED_SECRET_"))

    def test_ndjson_auto_detect_and_cli_roundtrip(self) -> None:
        in_file = Path(self.tmp.name) / "alerts.ndjson"
        out_file = Path(self.tmp.name) / "alerts.san.ndjson"
        re_file = Path(self.tmp.name) / "alerts.re.ndjson"
        lines = [
            json.dumps({"rule": {"id": "1001"}, "agent": {"name": "NODE-ALPHA"}, "srcip": "1.0.0.1"}),
            json.dumps({"rule": {"id": "1002"}, "agent": {"name": "NODE-ALPHA"}, "srcip": "1.0.0.1", "dstuser": "mcosta"}),
        ]
        raw = "\n".join(lines) + "\n"
        in_file.write_text(raw, encoding="utf-8")
        self.assertEqual(detect_json_format(raw, str(in_file)), "ndjson")

        r1 = subprocess.run(
            [sys.executable, "-m", "soc_shield.cli", "--home", str(self.home),
             "sanitize", "--case", "WZ-NDJSON", "--in", str(in_file), "--out", str(out_file),
             "--strict", "--no-confirm"],
            cwd=str(PROJECT_ROOT), env=self.env, capture_output=True, text=True, check=False,
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)
        out_lines = [ln for ln in out_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(out_lines), 2)
        obj1, obj2 = json.loads(out_lines[0]), json.loads(out_lines[1])
        self.assertEqual(obj1["agent"]["name"], obj2["agent"]["name"])
        self.assertEqual(obj1["srcip"], obj2["srcip"])
        self.assertTrue(obj2["dstuser"].startswith("USER_"))

        r2 = subprocess.run(
            [sys.executable, "-m", "soc_shield.cli", "--home", str(self.home),
             "rehydrate", "--case", "WZ-NDJSON", "--in", str(out_file), "--out", str(re_file)],
            cwd=str(PROJECT_ROOT), env=self.env, capture_output=True, text=True, check=False,
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)
        re_lines = [ln for ln in re_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(json.loads(re_lines[1])["dstuser"], "mcosta")
        self.assertEqual(json.loads(re_lines[0])["srcip"], "1.0.0.1")

    def test_dlp_usb_ndjson_masks_user_file_and_path(self) -> None:
        raw = "\n".join([
            json.dumps({
                "timestamp": "2026-08-28T21:54:40+0100",
                "event": "usb_copy",
                "severity": "high",
                "file": "folha_salarial_01.xlsx",
                "destination_path": "E:\\pasta_sensivel\\folha_salarial_01.xlsx",
                "drive": "E:\\",
                "user": "utilizador.demo",
                "matches": ["PortugueseNIF", "IBAN_PT"],
                "action_taken": "quarantined",
            }),
            json.dumps({
                "timestamp": "2026-08-28T21:54:45+0100",
                "event": "usb_connected",
                "drive": "E:\\",
                "severity": "medium",
                "user": "utilizador.demo",
            }),
        ]) + "\n"
        vault = VaultData.new("case-dlp")
        san = Sanitizer(vault)
        clean, _stats = sanitize_json_text(raw, san, mode="ndjson")
        self.assertNotIn("utilizador.demo", clean)
        self.assertNotIn("folha_salarial_01", clean)
        self.assertNotIn("pasta_sensivel", clean)
        line1 = json.loads(clean.splitlines()[0])
        line2 = json.loads(clean.splitlines()[1])
        self.assertEqual(line1["user"], "USER_01")
        self.assertEqual(line2["user"], "USER_01")
        self.assertEqual(line1["file"], "FILE_01.xlsx")
        self.assertEqual(line1["destination_path"], "PATH_01.xlsx")
        # Round-trip restores all values cleanly
        restored, _c = rehydrate_json_text(clean, vault, mode="ndjson")
        r1 = json.loads(restored.splitlines()[0])
        self.assertEqual(r1["user"], "utilizador.demo")
        self.assertEqual(r1["file"], "folha_salarial_01.xlsx")
        self.assertEqual(r1["destination_path"], "e:\\pasta_sensivel\\folha_salarial_01.xlsx")


if __name__ == "__main__":
    unittest.main(verbosity=2)
