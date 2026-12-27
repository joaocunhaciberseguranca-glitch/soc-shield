"""Pre-flight leakage detector (fail-closed gate before sending to cloud LLM).

Inspects already-sanitized text for residual sensitive data:
- Unmasked private keys, JWTs, known secret prefixes
- Non-documentation IPv4 / IPv6 addresses
- Non-.example emails or URLs
- High-entropy strings (possible unknown API keys/tokens)
- Any remaining literal from custom_terms.txt
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import patterns as pat

# Tokens with length >= 20 and Shannon entropy >= 4.2 bits/char trigger WARNING.
ENTROPY_TOKEN_RE = re.compile(r"\b[A-Za-z0-9+/=_\-]{20,}\b")
PLACEHOLDER_EXACT_RE = re.compile(
    r"^(?:HASH_(?:SHA256|SHA1|MD5)_\d+|CUSTOM_TERM_\d+|MAC_ADDR_\d+|IBAN_ANON_\d+|NIF_ANON_\d+|PHONE_ANON_\d+|USER_\d+|HOST_\d+|(?:FILE|PATH)_\d+(?:\.[A-Za-z0-9]{1,7})?|<REDACTED_[A-Z_]+_\d+>)$"
)


@dataclass
class Finding:
    severity: str  # CRITICAL | HIGH | WARNING
    category: str
    line_no: int
    excerpt: str  # Truncated/masked excerpt — never dumps raw secrets

    def to_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity,
            "category": self.category,
            "line_no": self.line_no,
            "excerpt": self.excerpt,
        }


@dataclass
class InspectionReport:
    passed: bool
    findings: list[Finding] = field(default_factory=list)
    placeholder_counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "placeholder_counts": self.placeholder_counts,
        }


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _safe_excerpt(val: str) -> str:
    """Return a masked preview so audit/inspection output itself never leaks secrets."""
    if len(val) <= 6:
        return "***"
    return f"{val[:3]}...({len(val)} chars)"


def _count_placeholders(text: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for marker in pat.iter_default_placeholder_markers():
        c = text.count(marker)
        if c > 0:
            counts[marker] = c
    return counts


def inspect_text(
    text: str,
    custom_terms_path: Path | None = None,
    *,
    strict: bool = False,
) -> InspectionReport:
    findings: list[Finding] = []
    literals, _regexes = pat.load_custom_terms(custom_terms_path)

    for line_no, line in enumerate(text.splitlines(), start=1):
        # 1. Residual private keys / JWTs / known secrets
        if "PRIVATE KEY-----" in line:
            findings.append(Finding("CRITICAL", "RESIDUAL_PRIVATE_KEY", line_no, "PEM private key marker detected"))
        for m in pat.JWT_RE.finditer(line):
            findings.append(Finding("CRITICAL", "RESIDUAL_JWT", line_no, _safe_excerpt(m.group(0))))
        for m in pat.KNOWN_SECRET_TOKEN_RE.finditer(line):
            findings.append(Finding("CRITICAL", "RESIDUAL_SECRET_TOKEN", line_no, _safe_excerpt(m.group(0))))

        # 2. Residual non-documentation IPv4
        for m in pat.IPV4_RE.finditer(line):
            val = m.group(0)
            addr = pat.is_valid_ipv4(val)
            if addr is None or addr.is_loopback or pat.is_placeholder_ip(val):
                continue
            findings.append(Finding("HIGH", "RESIDUAL_IPV4", line_no, _safe_excerpt(val)))

        # 3. Residual non-documentation IPv6
        for m in pat.IPV6_RE.finditer(line):
            val = m.group(0)
            addr = pat.is_valid_ipv6(val)
            if addr is None or addr == ipaddress.IPv6Address("::1") or pat.is_placeholder_ip(val):
                continue
            findings.append(Finding("HIGH", "RESIDUAL_IPV6", line_no, _safe_excerpt(val)))

        # 4. Residual non-.example emails
        for m in pat.EMAIL_RE.finditer(line):
            val = m.group(0)
            if not val.lower().endswith(".example"):
                findings.append(Finding("HIGH", "RESIDUAL_EMAIL", line_no, _safe_excerpt(val)))

        # 5. Residual URLs with non-.example hosts
        for m in pat.URL_RE.finditer(line):
            val = m.group(0)
            try:
                host = (urlsplit(val).hostname or "").lower()
            except ValueError:
                host = ""
            if host and not host.endswith(".example") and not pat.is_placeholder_ip(host):
                findings.append(Finding("HIGH", "RESIDUAL_URL", line_no, _safe_excerpt(val)))

        # 6. Residual custom blocklist literals
        line_low = line.lower()
        for lit in literals:
            if lit.lower() in line_low:
                findings.append(Finding("CRITICAL", "RESIDUAL_CUSTOM_TERM", line_no, _safe_excerpt(lit)))

        # 7. High-entropy unknown tokens (warning)
        for m in ENTROPY_TOKEN_RE.finditer(line):
            tok = m.group(0)
            if PLACEHOLDER_EXACT_RE.match(tok):
                continue
            if "REDACTED" in tok or "HASH_" in tok or "CUSTOM_TERM_" in tok:
                continue
            ent = shannon_entropy(tok)
            if ent >= 4.2:
                findings.append(
                    Finding(
                        "WARNING",
                        "HIGH_ENTROPY_TOKEN",
                        line_no,
                        f"entropy={ent:.2f} len={len(tok)} {_safe_excerpt(tok)}",
                    )
                )

    blocking_levels = {"CRITICAL", "HIGH", "WARNING"} if strict else {"CRITICAL", "HIGH"}
    passed = not any(f.severity in blocking_levels for f in findings)
    return InspectionReport(
        passed=passed,
        findings=findings,
        placeholder_counts=_count_placeholders(text),
    )
