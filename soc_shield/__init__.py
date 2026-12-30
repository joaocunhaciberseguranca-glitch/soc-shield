"""soc-shield: local-only SOC anonymization, inspection, and rehydration toolkit.

Design principles:
- Zero network imports or external telemetry.
- Fail-closed cryptography (AES-256-GCM + PBKDF2-HMAC-SHA256, 600k iterations).
- Secrets (private keys, JWTs, API keys, passwords) are irreversibly redacted and
  NEVER persisted in the encrypted vault.
- Tamper-evident local hash-chained audit trail with zero sensitive payloads.
"""

__version__ = "1.0.1"
__all__ = ["__version__"]
