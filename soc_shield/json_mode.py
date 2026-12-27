"""Structure-aware JSON / NDJSON sanitizer and rehydrator for SIEM alerts.

Supports:
- Standard JSON (objects, arrays, nested structures)
- NDJSON / JSON Lines (one JSON object per line, e.g. Wazuh alerts.json)

Security invariants:
- JSON keys are preserved verbatim (keeps rule.id, data.srcip, agent.name intact).
- Secret keys (password, token, api_key, authorization, cookie, etc.) are
  irreversibly redacted even if their value lacks a known prefix.
- Identity keys (user, srcuser, dstuser, username, account_name) and host keys
  (agent.name, hostname, computer, fqdn) are deterministically pseudonymized
  even when they do not match regex patterns.
- Output is always guaranteed to be valid JSON / NDJSON.
"""

from __future__ import annotations

import json
import re
from typing import Any

from .sanitizer import Sanitizer, SanitizeStats, rehydrate_text

# Exact lowercase key or dotted suffix that ALWAYS triggers irreversible redaction
SECRET_FIELD_KEYS = {
    "password",
    "passwd",
    "pwd",
    "secret",
    "client_secret",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "id_token",
    "token",
    "auth_token",
    "authorization",
    "proxy-authorization",
    "private_key",
    "cookie",
    "set-cookie",
    "session_id",
    "sessionid",
    "credential",
    "credentials",
    "sas_token",
    "connection_string",
}

# Exact lowercase full dotted path or leaf key for reversible user pseudonymization
USER_FIELD_KEYS = {
    "user",
    "srcuser",
    "dstuser",
    "username",
    "targetuser",
    "targetusername",
    "subjectusername",
    "account_name",
    "samaccountname",
    "logon_user",
    "user_name",
}
USER_DOTTED_PATHS = {
    "user.name",
    "source.user.name",
    "destination.user.name",
    "data.srcuser",
    "data.dstuser",
    "data.win.eventdata.targetusername",
    "data.win.eventdata.subjectusername",
}

# Exact lowercase full dotted path or leaf key for reversible host/agent pseudonymization
HOST_FIELD_KEYS = {
    "hostname",
    "computer",
    "computername",
    "workstation",
    "workstationname",
    "src_host",
    "dst_host",
    "fqdn",
}
HOST_DOTTED_PATHS = {
    "agent.name",
    "host.name",
    "host.hostname",
    "data.win.system.computer",
    "data.hostname",
}

# File / path keys (preserves file extension for forensic context!)
FILE_FIELD_KEYS = {
    "file",
    "filename",
    "file_name",
    "target_filename",
}
PATH_FIELD_KEYS = {
    "destination_path",
    "source_path",
    "filepath",
    "file_path",
    "target_path",
}

# Values that should NOT be pseudonymized as users/hosts (already placeholders or empty)
_SKIP_VALUES = {"", "-", "null", "none", "n/a", "unknown", "system", "local service", "network service"}


def _is_already_placeholder(value: str) -> bool:
    return value.startswith(("<REDACTED_", "USER_", "HOST_", "FILE_", "PATH_", "CUSTOM_TERM_", "HASH_"))


def _merge_stats(target: SanitizeStats, other: SanitizeStats) -> None:
    target.redacted_secrets += other.redacted_secrets
    for k, v in other.reversible_replacements.items():
        target.reversible_replacements[k] = target.reversible_replacements.get(k, 0) + v


def _sanitize_value(
    value: Any,
    sanitizer: Sanitizer,
    stats: SanitizeStats,
    dotted_path: str,
    leaf_key: str,
) -> Any:
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for k, v in value.items():
            k_str = str(k)
            k_low = k_str.lower()
            child_path = f"{dotted_path}.{k_low}" if dotted_path else k_low
            result[k_str] = _sanitize_value(v, sanitizer, stats, child_path, k_low)
        return result

    if isinstance(value, list):
        return [
            _sanitize_value(item, sanitizer, stats, dotted_path, leaf_key)
            for item in value
        ]

    if not isinstance(value, str):
        return value

    stripped = value.strip()
    if not stripped:
        return value

    # 1. Secret field key -> irreversible redaction (never stored in vault)
    if leaf_key in SECRET_FIELD_KEYS:
        if stripped.startswith("<REDACTED_"):
            return value
        return sanitizer._next_secret_tag("SECRET", stats)

    # 2. Identity / user field key -> deterministic USER_NN
    if (
        (dotted_path in USER_DOTTED_PATHS or leaf_key in USER_FIELD_KEYS)
        and stripped.lower() not in _SKIP_VALUES
        and not _is_already_placeholder(stripped)
        and "@" not in stripped
    ):
        return sanitizer._get_or_create(
            stripped,
            "USER",
            lambda idx: f"USER_{idx:02d}",
            stats,
            normalize_key=True,
        )

    # 3. Host / agent field key -> deterministic HOST_NN
    if (
        (dotted_path in HOST_DOTTED_PATHS or leaf_key in HOST_FIELD_KEYS)
        and stripped.lower() not in _SKIP_VALUES
        and not _is_already_placeholder(stripped)
    ):
        return sanitizer._get_or_create(
            stripped,
            "HOST",
            lambda idx: f"HOST_{idx:02d}",
            stats,
            normalize_key=True,
        )

    # 3b. Filename key -> deterministic FILE_NN.<ext> (keeps extension for triage context)
    if (
        leaf_key in FILE_FIELD_KEYS
        and stripped.lower() not in _SKIP_VALUES
        and not _is_already_placeholder(stripped)
    ):
        dot = stripped.rfind(".")
        ext = stripped[dot:].lower() if 0 < dot < len(stripped) - 1 and len(stripped) - dot <= 8 else ""
        return sanitizer._get_or_create(
            stripped,
            "FILE",
            lambda idx, _ext=ext: f"FILE_{idx:02d}{_ext}",
            stats,
            normalize_key=True,
        )

    # 3c. File/destination path key -> deterministic PATH_NN.<ext>
    if (
        leaf_key in PATH_FIELD_KEYS
        and stripped.lower() not in _SKIP_VALUES
        and not _is_already_placeholder(stripped)
    ):
        dot = stripped.rfind(".")
        slash = max(stripped.rfind("\\"), stripped.rfind("/"))
        ext = stripped[dot:].lower() if dot > slash and 0 < len(stripped) - dot <= 8 else ""
        return sanitizer._get_or_create(
            stripped,
            "PATH",
            lambda idx, _ext=ext: f"PATH_{idx:02d}{_ext}",
            stats,
            normalize_key=True,
        )

    # 4. General string sanitization (IPs, domains, URLs, emails, hashes, secrets, etc.)
    cleaned, sub_stats = sanitizer.sanitize_text(value)
    _merge_stats(stats, sub_stats)
    return cleaned


def detect_json_format(text: str, input_path: str | None = None) -> str:
    """Detect 'json', 'ndjson', or 'text' safely without modifying content."""
    stripped = text.strip()
    if not stripped:
        return "text"

    suffix = (input_path or "").lower()
    if suffix.endswith((".ndjson", ".jsonl")):
        return "ndjson"

    if stripped[0] in "{[":
        try:
            json.loads(stripped)
            return "json"
        except json.JSONDecodeError:
            # Check if every non-empty line is valid JSON (NDJSON / Wazuh alerts.json)
            lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
            if len(lines) > 1 and all(ln[0] in "{[" for ln in lines):
                try:
                    for ln in lines:
                        json.loads(ln)
                    return "ndjson"
                except json.JSONDecodeError:
                    return "text"

    return "text"


def _propagate_known_entities(value: Any, pairs: list[tuple[re.Pattern[str], str]]) -> Any:
    """Propagate USER_NN / HOST_NN discovered in JSON keys into free-text fields like full_log."""
    if not pairs:
        return value
    if isinstance(value, dict):
        return {str(k): _propagate_known_entities(v, pairs) for k, v in value.items()}
    if isinstance(value, list):
        return [_propagate_known_entities(item, pairs) for item in value]
    if isinstance(value, str):
        out = value
        for pattern, placeholder in pairs:
            out = pattern.sub(placeholder, out)
        return out
    return value


def _build_entity_patterns(sanitizer: Sanitizer) -> list[tuple[re.Pattern[str], str]]:
    items = [
        (real, ph)
        for real, ph in sanitizer.vault.forward_map.items()
        if ph.startswith(("USER_", "HOST_")) and len(real) >= 3
    ]
    items.sort(key=lambda kv: len(kv[0]), reverse=True)
    return [
        (re.compile(r"(?<![A-Za-z0-9_.-])" + re.escape(real) + r"(?![A-Za-z0-9_.-])", re.IGNORECASE), ph)
        for real, ph in items
    ]


def sanitize_json_text(
    text: str,
    sanitizer: Sanitizer,
    *,
    mode: str = "json",
    pretty: bool = True,
) -> tuple[str, SanitizeStats]:
    """Sanitize a JSON or NDJSON payload while preserving exact structure and keys."""
    stats = SanitizeStats()

    if mode == "ndjson":
        objs = []
        for raw_line in text.splitlines():
            stripped = raw_line.strip()
            if not stripped:
                continue
            obj = json.loads(stripped)
            objs.append(_sanitize_value(obj, sanitizer, stats, "", ""))
        patterns = _build_entity_patterns(sanitizer)
        out_lines = [
            json.dumps(_propagate_known_entities(o, patterns), ensure_ascii=False)
            for o in objs
        ]
        return "\n".join(out_lines) + ("\n" if out_lines else ""), stats

    if mode == "json":
        obj = json.loads(text)
        cleaned_obj = _sanitize_value(obj, sanitizer, stats, "", "")
        patterns = _build_entity_patterns(sanitizer)
        cleaned_obj = _propagate_known_entities(cleaned_obj, patterns)
        indent = 2 if pretty else None
        return json.dumps(cleaned_obj, ensure_ascii=False, indent=indent) + "\n", stats

    raise ValueError(f"Unsupported JSON mode: {mode!r}")


def _rehydrate_value(value: Any, vault_data: Any) -> tuple[Any, int]:
    if isinstance(value, dict):
        total = 0
        out: dict[str, Any] = {}
        for k, v in value.items():
            rv, c = _rehydrate_value(v, vault_data)
            out[str(k)] = rv
            total += c
        return out, total
    if isinstance(value, list):
        total = 0
        out_list = []
        for item in value:
            rv, c = _rehydrate_value(item, vault_data)
            out_list.append(rv)
            total += c
        return out_list, total
    if isinstance(value, str):
        return rehydrate_text(value, vault_data)
    return value, 0


def rehydrate_json_text(text: str, vault_data: Any, *, mode: str = "json", pretty: bool = True) -> tuple[str, int]:
    """Rehydrate a JSON or NDJSON payload locally while preserving valid JSON syntax."""
    if mode == "ndjson":
        total = 0
        out_lines: list[str] = []
        for raw_line in text.splitlines():
            stripped = raw_line.strip()
            if not stripped:
                continue
            obj = json.loads(stripped)
            restored, c = _rehydrate_value(obj, vault_data)
            total += c
            out_lines.append(json.dumps(restored, ensure_ascii=False))
        return "\n".join(out_lines) + ("\n" if out_lines else ""), total

    if mode == "json":
        obj = json.loads(text)
        restored, c = _rehydrate_value(obj, vault_data)
        indent = 2 if pretty else None
        return json.dumps(restored, ensure_ascii=False, indent=indent) + "\n", c

    raise ValueError(f"Unsupported JSON mode: {mode!r}")
