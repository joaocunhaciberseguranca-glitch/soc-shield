# Changelog

All notable changes to `soc-shield` are documented in this file following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [1.0.1] - 2026-12-30
### Added
- **OpenSSF Best Practices Governance:** Added `CHANGELOG.md`, `CONTRIBUTING.md`, coordinated vulnerability disclosure SLAs in `SECURITY.md`, and CI/License badges in `README.md`.
- **Automated CI Hardening:** Upgraded GitHub Actions to Node.js 24 (`actions/checkout@v6`, `actions/setup-python@v6`), added `bandit -ll`, `ruff`, and reusable `aegis-open` white-box security auditing (`SARIF 2.1.0`).

### Fixed
- Removed executable shebang lines from `deploy/generate_wazuh_rules.py` and `deploy/wazuh_to_socshield.py` and fixed import spacing to pass strict Ruff checks (`EXE001`, `I001`) on Linux CI.

## [1.0.0] - 2026-12-27
### Added
- **Zero-Network Core (`soc_shield/`):** Offline CLI and local Flask Web UI (`127.0.0.1` only) with AST-enforced zero-network and zero-subprocess guarantee.
- **Deterministic Pseudonymization & Irreversible Secret Redaction:** Validates Portuguese NIF (`mod-11`), IBAN (`mod-97`), IPs, emails, URLs, paths, usernames, hostnames, and local `custom_terms.txt`, while irreversibly redacting secrets (`password`, `api_key`, JWTs, private keys).
- **Authenticated Encryption Vaults (`AES-256-GCM`):** Per-case vaults with `PBKDF2-HMAC-SHA256` (600,000 iterations), AAD bound to `format|case_id`, GDPR retention TTLs, atomic writes, and secure purge.
- **Tamper-Evident Audit Chain:** Local `SHA-256` hash-chained `audit.jsonl` with zero sensitive payloads.
- **Immediate Local Triage & Risk-Driven Wazuh XML Generator:** Offline triage (`0–100` risk score, MITRE ATT&CK hints, Sigma YAML drafts) and DeTT&CT layer-to-Wazuh XML rule converter (`deploy/generate_wazuh_rules.py`).
- **Automated Security Verification:** `22/22` unit tests, `0` CVEs (`pip-audit`), `0` Bandit issues, and POSIX `0o700`/`0o600` permission hardening verified on Linux CI.
