"""Tamper-evident local JSONL audit log (hash-chained with SHA-256).

Never logs raw values, passwords, secret contents, or personal data.
Only records operational metadata: UTC timestamp, event type, case ID,
operator hash prefix, item counts, artifact SHA-256 digest, and outcome.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


def _canonical_json(data: dict[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _compute_entry_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    digest = hashlib.sha256()
    digest.update(prev_hash.encode("ascii"))
    digest.update(b"|")
    digest.update(_canonical_json(payload).encode("ascii"))
    return digest.hexdigest()


def _operator_tag() -> str:
    try:
        user = getpass.getuser()
    except (OSError, KeyError, ImportError):
        user = "unknown"
    return "op_" + hashlib.sha256(user.encode("utf-8", errors="replace")).hexdigest()[:12]


def default_audit_path(base_dir: Path) -> Path:
    return base_dir / "audit.jsonl"


def _restrict_permissions(path: Path) -> None:
    try:
        mode = 0o700 if path.is_dir() else 0o600
        os.chmod(path, mode)
    except OSError:
        # Windows ACLs differ from POSIX modes; documented in COMPLIANCE.md.
        pass


def append_audit_event(
    audit_path: Path,
    event: str,
    case_id: str | None,
    status: str,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Append a hash-chained audit record without sensitive values."""
    audit_path.parent.mkdir(parents=True, exist_ok=True)

    prev_hash = GENESIS_HASH
    if audit_path.exists():
        last_line = ""
        with audit_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if stripped:
                    last_line = stripped
        if last_line:
            last_obj = json.loads(last_line)
            prev_hash = str(last_obj.get("entry_hash", GENESIS_HASH))

    payload: dict[str, Any] = {
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "event": event,
        "case_id": case_id or "-",
        "operator": _operator_tag(),
        "status": status,
        "details": details or {},
    }
    entry_hash = _compute_entry_hash(prev_hash, payload)
    record = {
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
        **payload,
    }

    with audit_path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(_canonical_json(record) + "\n")
        fh.flush()
        try:
            os.fsync(fh.fileno())
        except OSError:
            pass

    _restrict_permissions(audit_path)
    return record


def verify_audit_chain(audit_path: Path) -> tuple[bool, int, str]:
    """Verify hash chain integrity of audit.jsonl.

    Returns (is_valid, entry_count, message).
    """
    if not audit_path.exists():
        return True, 0, "No audit log file found (0 entries)."

    expected_prev = GENESIS_HASH
    count = 0
    with audit_path.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError as exc:
                return False, count, f"Line {line_no}: invalid JSON ({exc})."

            recorded_prev = record.get("prev_hash")
            recorded_hash = record.get("entry_hash")
            if recorded_prev != expected_prev:
                return (
                    False,
                    count,
                    f"Line {line_no}: broken chain (expected prev_hash={expected_prev[:12]}..., got {str(recorded_prev)[:12]}...).",
                )

            payload = {
                k: v for k, v in record.items() if k not in ("prev_hash", "entry_hash")
            }
            computed = _compute_entry_hash(expected_prev, payload)
            if recorded_hash != computed:
                return (
                    False,
                    count,
                    f"Line {line_no}: entry_hash mismatch (tampering detected).",
                )

            expected_prev = computed
            count += 1

    return True, count, f"Audit chain intact ({count} verified entries)."
