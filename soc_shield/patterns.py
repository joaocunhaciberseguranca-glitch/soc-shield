"""Ordered deterministic detection patterns for SOC log and artifact sanitization.

No network access. Uses only Python standard library modules.
Includes validation helpers for Portuguese NIF (mod-11) and IBAN (mod-97) to
reduce false positives on generic numeric strings.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterable
from pathlib import Path

# --- Irreversible secret patterns (NEVER stored in vault) ---
# Strictly bounded non-overlapping PEM matcher (linear time, ReDoS-safe)
PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----[^-]{1,16384}-----END [A-Z0-9 ]{0,32}PRIVATE KEY-----"
)


def redact_pem_private_keys(text: str, next_tag: Callable[[], str]) -> str:
    """Linear-time O(n) PEM private key block redactor (zero regex backtracking)."""
    begin_prefix = "-----BEGIN "
    key_suffix = "PRIVATE KEY-----"
    end_prefix = "-----END "
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        start = text.find(begin_prefix, pos)
        if start == -1:
            out.append(text[pos:])
            break
        header_end = text.find(key_suffix, start + len(begin_prefix), start + len(begin_prefix) + 48)
        if header_end == -1:
            out.append(text[pos : start + len(begin_prefix)])
            pos = start + len(begin_prefix)
            continue
        body_start = header_end + len(key_suffix)
        end_start = text.find(end_prefix, body_start, body_start + 32768)
        if end_start == -1:
            out.append(text[pos : body_start])
            pos = body_start
            continue
        end_finish = text.find(key_suffix, end_start + len(end_prefix), end_start + len(end_prefix) + 48)
        if end_finish == -1:
            out.append(text[pos : body_start])
            pos = body_start
            continue
        out.append(text[pos:start])
        out.append(next_tag())
        pos = end_finish + len(key_suffix)
    return "".join(out)

JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
)

# Well-known token/API key formats + key=value secret assignments
KNOWN_SECRET_TOKEN_RE = re.compile(
    r"\b(?:"
    r"AKIA[0-9A-Z]{16}"  # AWS Access Key ID
    r"|ASIA[0-9A-Z]{16}"  # AWS Temporary Access Key ID
    r"|gh[pousr]_[A-Za-z0-9]{20,255}"  # GitHub classic tokens
    r"|github_pat_[A-Za-z0-9_]{22,255}"  # GitHub fine-grained PAT
    r"|xox[baprs]-[A-Za-z0-9-]{10,255}"  # Slack tokens
    r"|AIza[0-9A-Za-z\-_]{35}"  # Google API key
    r"|sk-[A-Za-z0-9_-]{20,}"  # Common LLM/API secret keys
    r")\b"
)

# Authorization header bearer/basic values
AUTH_HEADER_RE = re.compile(
    r"(?i)(\b(?:authorization|proxy-authorization)\s*[:=]\s*(?:bearer|basic)\s+)([A-Za-z0-9._~+/=-]{8,})"
)

# Generic key=value secret assignments (password, secret, api_key, token, client_secret, etc.)
KV_SECRET_RE = re.compile(
    r"(?i)(\b(?:password|passwd|pwd|secret|client_secret|api[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?id|private[_-]?key|sas[_-]?token|connection[_-]?string)\s*[:=]\s*['\"]?)([^\s'\",;&}{]{6,})"
)

# --- Reversible artifact patterns ---
URL_RE = re.compile(
    r"\b(?:https?|ftp)://[A-Za-z0-9.\-:\[\]]+(?:/[^\s\"'<>)\]]*)?",
    re.IGNORECASE,
)

EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b"
)

# IBAN (EU/EEA & general 15-34 chars, allowing optional spaces)
IBAN_RE = re.compile(
    r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b"
)

# Portuguese NIF: 9 digits (bounded non-overlapping separator prevents polynomial backtracking)
PT_NIF_LABELED_RE = re.compile(
    r"(?i)(\b(?:nif|nipc|contribuinte|tax[_ -]?id)(?:\s{0,4}[:=#]\s{0,4}|\s{1,4}))(\d{9})\b"
)

# Portuguese phone numbers (+351 / 00351)
PT_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+351|00351)[ -]?\d{3}[ -]?\d{3}[ -]?\d{3}(?!\d)"
)

# File hashes (ordered longest to shortest)
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")

# IPv6 (simplified strict matcher for full/compressed forms with >= 2 colons)
IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}(?![A-Za-z0-9:])"
    r"|(?<![A-Za-z0-9:])(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}(?![A-Za-z0-9:])"
    r"|(?<![A-Za-z0-9:])::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}(?![A-Za-z0-9:])"
)

# IPv4 (strict 0-255 validation happens in Python via ipaddress.IPv4Address)
IPV4_RE = re.compile(
    r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])"
)

# MAC address (colon or hyphen separated)
MAC_RE = re.compile(
    r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"
)

# Windows and POSIX user profile paths
WIN_USER_PATH_RE = re.compile(r"(?i)(C:\\Users\\)([^\\/\s\"'<>:|?*]+)")
POSIX_USER_PATH_RE = re.compile(r"(/home/)([^/\s\"'<>:|?*]+)")

# Conservative bare domain regex (avoids file extensions)
BARE_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:pt|eu|com|net|org|gov|edu|io|co|uk|de|fr|es|nl|be|it|ch|us|info|biz|cloud|app|dev|internal|local|corp|lan|int)\b",
    re.IGNORECASE,
)

# Documentation IPv4 prefixes (RFC 5737) for public IP placeholders
DOC_IPV4_PREFIXES = ("192.0.2.", "198.51.100.", "203.0.113.")

# Internal placeholder prefixes (RFC 1918 reserved slot inside 10.255.0.0/16)
INT_PLACEHOLDER_PREFIXES = ("10.255.0.", "10.255.1.", "10.255.2.")


def is_valid_ipv4(value: str) -> ipaddress.IPv4Address | None:
    try:
        return ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        return None


def is_valid_ipv6(value: str) -> ipaddress.IPv6Address | None:
    try:
        return ipaddress.IPv6Address(value)
    except ipaddress.AddressValueError:
        return None


def is_placeholder_ip(value: str) -> bool:
    if value.startswith(DOC_IPV4_PREFIXES) or value.startswith(INT_PLACEHOLDER_PREFIXES):
        return True
    return value.lower().startswith("2001:db8:")


def is_valid_pt_nif(digits: str) -> bool:
    """Validate Portuguese NIF/NIPC using official modulo-11 check digit."""
    if len(digits) != 9 or not digits.isdigit():
        return False
    valid_first = {"1", "2", "3", "5", "6", "7", "8", "9"}
    if digits[0] not in valid_first:
        return False
    total = sum(int(digits[i]) * (9 - i) for i in range(8))
    remainder = total % 11
    check = 0 if remainder < 2 else 11 - remainder
    return check == int(digits[8])


def is_valid_iban(raw: str) -> bool:
    """Validate IBAN structure and ISO 7064 mod-97-10 checksum."""
    cleaned = raw.replace(" ", "").upper()
    if len(cleaned) < 15 or len(cleaned) > 34 or not cleaned.isalnum():
        return False
    if not (cleaned[:2].isalpha() and cleaned[2:4].isdigit()):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    numeric = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    try:
        return int(numeric) % 97 == 1
    except ValueError:
        return False


def load_custom_terms(terms_path: Path | None) -> tuple[list[str], list[re.Pattern[str]]]:
    """Load local blocklist terms (literals and optional 'regex:' rules).

    Lines starting with '#' or blank lines are ignored.
    """
    if terms_path is None:
        return [], []
    literals: list[str] = []
    regexes: list[re.Pattern[str]] = []
    for raw_line in terms_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("regex:"):
            pattern_str = line[6:].strip()
            if pattern_str:
                regexes.append(re.compile(pattern_str, re.IGNORECASE))
        else:
            literals.append(line)
    # Longest literal first prevents partial replacement collisions.
    literals.sort(key=len, reverse=True)
    return literals, regexes


def iter_default_placeholder_markers() -> Iterable[str]:
    return (
        "<REDACTED_PRIVATE_KEY_",
        "<REDACTED_JWT_",
        "<REDACTED_SECRET_",
        "HASH_SHA256_",
        "HASH_SHA1_",
        "HASH_MD5_",
        "CUSTOM_TERM_",
        "MAC_ADDR_",
        "IBAN_ANON_",
        "NIF_ANON_",
        "PHONE_ANON_",
        "USER_",
        "HOST_",
        "dom-",
        ".example",
    )
