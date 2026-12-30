# `soc-shield` — Local Zero-Network Log Pseudonymization & SOC Triage

[![CI](https://github.com/joaocunhaciberseguranca-glitch/soc-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/joaocunhaciberseguranca-glitch/soc-shield/actions/workflows/ci.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/19096/badge)](https://www.bestpractices.dev/projects/19096)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Zero-Network Core](https://img.shields.io/badge/Core-Zero--Network%20AST%20Verified-brightgreen.svg)](#key-features)

> **Versão em Português:** [README.pt.md](./README.pt.md) | **Detailed PT Docs:** [MANUAL_UTILIZADOR.md](./MANUAL_UTILIZADOR.md) · [COMPLIANCE.md](./COMPLIANCE.md) · [SECURITY.md](./SECURITY.md) · [CHANGELOG.md](./CHANGELOG.md) · [CONTRIBUTING.md](./CONTRIBUTING.md)

**`soc-shield`** is an **offline, zero-network, CPU-only** security tool (CLI + hardened local Flask Web UI) designed to help SOC analysts and GRC teams **minimize and pseudonymize sensitive log data** before any external/cloud-assisted LLM analysis — and **rehydrate** findings strictly offline afterward.

> **Honest Compliance Disclaimer:** `soc-shield` supports privacy-by-design and data minimization workflows aligned with **GDPR, NIS 2, ISO/IEC 27001, NIST CSF, and OWASP**. It is **not** a certification tool and does not replace formal legal/DPO review, staging validation, or institutional governance controls.

---

## Key Features

- **Strictly Zero-Network Core (`soc_shield/`):** Enforced by automated static AST unit tests. Network-facing Wazuh/OpenSearch sync lives separately in `deploy/wazuh_to_socshield.py`.
- **Reversible Pseudonymization + Irreversible Secret Redaction:**
  - Deterministically maps IPs (RFC 5737 / RFC 1918 / RFC 3849), domains, URLs (query strings redacted), emails, Windows/POSIX paths, validated **Portuguese NIF (`mod-11`)**, **IBAN (`mod-97`)**, usernames, hostnames, filenames, and local `custom_terms.txt` entries.
  - **Irreversibly redacts** private keys, JWTs, API keys, tokens, and password fields (`<REDACTED_SECRET_NN>`) — secrets are **never** written to vaults.
- **Structure-Aware JSON / NDJSON Mode:** Preserves Wazuh/OpenSearch/DLP JSON schemas (`rule.id`, `rule.level`, `data.*`, `user`, `file`, `destination_path`) and propagates discovered `USER_NN`/`HOST_NN` mappings into free-text fields like `full_log`.
- **Authenticated Encryption Vaults:** Per-case **`AES-256-GCM`** with **`PBKDF2-HMAC-SHA256` (600,000 iterations)**, AAD bound to `format|case_id`, GDPR retention TTLs, atomic writes, and best-effort purge.
- **Tamper-Evident Audit Log:** Local `audit.jsonl` hash-chained with **`SHA-256`** containing zero sensitive payloads.
- **Immediate Local Triage Engine (`triage` & Web UI):** Risk score (`0–100`), severity, MITRE ATT&CK hints, top agents/IPs/users/rules, NIS 2 / GDPR flags, and Sigma YAML drafts.
- **Risk-Driven Wazuh Rule Generator (`deploy/generate_wazuh_rules.py`):** Converts DeTT&CT / MITRE ATT&CK Navigator layers (`L1` risk & `L6` control gaps — explicitly ignoring `L4` data-source availability) into validated Wazuh XML rules plus a Markdown priority backlog report.

---

## Quick Start (Python 3.11+)

```powershell
# Clone and enter the repository
git clone https://github.com/joaocunhaciberseguranca-glitch/soc-shield.git
cd soc-shield

# Create an isolated virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install minimal runtime dependencies
pip install cryptography flask

# Run the automated test suite (22/22)
python -m unittest discover -s tests -v
```

### Option A — Local Web UI (`127.0.0.1` only)
```powershell
python -m soc_shield.cli serve --host 127.0.0.1 --port 8080
```
Open `http://127.0.0.1:8080` for 4 tabs: **Immediate Triage**, **Sanitize & Inspect**, **Offline Rehydrate**, and **Vaults & Audit**.

### Option B — CLI Workflow (Synthetic Sample)
```powershell
# 1. Generate a local custom terms template (NEVER share or commit this file)
python -m soc_shield.cli generate-terms-template --out custom_terms.txt

# 2. Sanitize strictly (fails with exit code 2 on any residual finding)
python -m soc_shield.cli sanitize --case DEMO-01 --in samples\demo_wazuh_alert.json --out demo_sanitized.json --terms samples\demo_terms.txt --format auto --strict

# 3. Inspect sanitized output before sharing externally (ALWAYS review visually too)
python -m soc_shield.cli inspect --in demo_sanitized.json --terms samples\demo_terms.txt

# 4. Run immediate offline triage + Sigma YAML draft
python -m soc_shield.cli triage --in samples\demo_wazuh_alert.json --sigma

# 5. Rehydrate offline after analysis (secrets remain redacted)
python -m soc_shield.cli rehydrate --case DEMO-01 --in demo_sanitized.json --out demo_rehydrated.json

# 6. Verify audit chain & purge closed cases (GDPR)
python -m soc_shield.cli list-cases
python -m soc_shield.cli audit-verify
python -m soc_shield.cli purge-case --case DEMO-01 --confirm
```

### Option C — Risk-Driven Wazuh XML Rule Generator
```powershell
python deploy\generate_wazuh_rules.py --layers path\to\layers.json --out-xml deploy\local_rules_priority.xml --out-report deploy\backlog_prioridades.md
```
> **Always validate generated rules in staging** with `/var/ossec/bin/wazuh-analysisd -t` and `/var/ossec/bin/wazuh-logtest` before deploying to production.

---

## Security & Verification Status

Verified locally on the public release copy:
- **`unittest`:** `22/22` tests passing (includes static AST zero-network check).
- **`pip-audit`:** `No known vulnerabilities found` (0 CVEs in isolated `.venv`).
- **`bandit -r soc_shield deploy`:** `0` Low / `0` Medium / `0` High issues (justified `# nosec` annotations for self-validated XML and scheme-checked `http`/`https` `urlopen`).
- **`ruff check .`:** `All checks passed!`.

See [SECURITY.md](./SECURITY.md) for responsible disclosure instructions.

---

## Operational Security Rules
1. Never commit `custom_terms.txt`, `layers_*.json`, `*.vault`, `audit.jsonl`, `triage_queue/`, or real logs.
2. Run `--strict` + `inspect` + **human visual review** before sharing any sanitized text externally.
3. For multi-user deployments via Docker (`docker compose up -d --build`) or `systemd`, always place `soc-shield` behind an internal reverse proxy with **TLS + institutional SSO/MFA**.

## Part of the Aegis Open-Source Cyber Defense Suite
`soc-shield` serves as the **privacy-preserving pseudonymization & AES-GCM vault layer** alongside:
- **[aegis-open](https://github.com/joaocunhaciberseguranca-glitch/aegis-open)** — Offline host auditor, RBVM, SHA-256 FIM, volatile memory hunter, behavioral NDR, GRC dossier, and defensive MCP server (automatically audits this repository in CI via GitHub Actions).
- **[endpoint-usb-dlp](https://github.com/joaocunhaciberseguranca-glitch/endpoint-usb-dlp)** & **[sysmon-wazuh-lab](https://github.com/joaocunhaciberseguranca-glitch/sysmon-wazuh-lab)** — Endpoint telemetry sources whose NDJSON/Wazuh logs can be pseudonymized offline with `soc-shield` before external AI review.
- **[aegis-ioc-portal](https://github.com/joaocunhaciberseguranca-glitch/aegis-ioc-portal)** — Hardened human-in-the-loop firewall IoC blocking portal (FortiGate® connector).

## License
Released under the [MIT License](./LICENSE).
