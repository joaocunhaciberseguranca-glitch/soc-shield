# Contributing to `soc-shield`

Thank you for contributing to privacy-first, offline-only open-source SOC tooling!

## Non-Negotiable Security & Engineering Rules
Every Pull Request MUST preserve these invariants:
1. **Strictly Zero-Network & Zero-Subprocess Core (`soc_shield/`):**
   - Enforced automatically by `tests/test_soc_shield.py::TestStaticZeroNetworkGuarantee`.
   - Any opt-in internal Wazuh/OpenSearch integration lives strictly under `deploy/` with verified TLS.
2. **Irreversible Secret Redaction:**
   - Secrets (private keys, passwords, JWTs, API keys, tokens) MUST NEVER be written to encrypted vaults or audit logs.
3. **Fail-Closed Cryptography & POSIX Permissions:**
   - Maintain `AES-256-GCM` + `PBKDF2-HMAC-SHA256` (600,000 iterations) + AAD binding, `0o700` on vault directories, and `0o600` on vault/audit files.
4. **Synthetic Test Data Only:**
   - Never commit real institutional logs, real PII, or real `custom_terms.txt`. Use RFC 5737 test IP ranges and synthetic fixtures only.
5. **Tests Required for New Features:**
   - Any new detector, sanitizer pattern, triage rule, or Web UI endpoint must include automated unit tests in `tests/`.

## Mandatory Local Verification Before Submitting a PR
```powershell
# 1. Run full unit test suite (22+ tests, includes static AST zero-network check)
python -m unittest discover -s tests -v

# 2. Static security analysis (Bandit SAST)
python -m bandit -r soc_shield deploy -ll

# 3. Linter (Ruff)
ruff check .

# 4. Dependency vulnerability audit (optional, in venv)
pip-audit
```

All checks must pass with **0 errors** before merge.
