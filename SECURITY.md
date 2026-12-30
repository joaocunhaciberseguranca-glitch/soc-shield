# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `soc-shield` (for example, a pseudonymization bypass, vault cryptography issue, or web UI security flaw):

1. **Do NOT open a public GitHub issue** with exploit details or real institutional logs.
2. Report it privately using GitHub Security Advisories (**Security → Advisories → Report a vulnerability**) on this repository.
3. Include a minimal **synthetic** reproduction payload (never real personal data, credentials, or internal IP/domain mappings).

### Response Targets
- **Initial acknowledgement:** within **72 hours**
- **Triage & severity assessment:** within **7 days**
- **Fix & coordinated disclosure:** target `< 14 days` for Critical/High findings

## Security Design Principles

- **Core package (`soc_shield/`) is strictly zero-network** (enforced by automated AST unit tests).
- Secrets (`password`, `api_key`, `token`, private keys, JWTs) are redacted **irreversibly** and never stored in vaults.
- Vaults use `AES-256-GCM` with `PBKDF2-HMAC-SHA256` (600,000 iterations) and associated authenticated data (AAD).
- Audit logs (`audit.jsonl`) are hash-chained with `SHA-256` and never store sensitive payloads.
- Always run `--strict` and perform human visual inspection before sharing sanitized outputs externally.

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` | ✅ Yes |
