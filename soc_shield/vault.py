"""Hardened local encrypted vault for reversible SOC pseudonymization maps.

Cryptographic design:
- KDF: PBKDF2-HMAC-SHA256, 600,000 iterations (OWASP recommended minimum).
- Salt: 16-byte CSPRNG per vault file (os.urandom(16)).
- AEAD: AES-256-GCM with 12-byte CSPRNG nonce per save.
- AAD: binds format version + case_id so ciphertext cannot be swapped across cases.
- Fail-closed: wrong password, tampered file, or case mismatch raises VaultError.
- Atomic write: temporary file in the same directory + os.replace().
"""

from __future__ import annotations

import base64
import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

VAULT_FORMAT = "soc-shield-vault-v1"
PBKDF2_ITERATIONS = 600_000
SALT_BYTES = 16
NONCE_BYTES = 12
KEY_BYTES = 32
MIN_PASSWORD_LEN = 12
DEFAULT_RETENTION_DAYS = 30

_CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")


class VaultError(Exception):
    """Base error for vault operations."""


class VaultAuthError(VaultError):
    """Authentication/decryption failure (wrong password or tampered ciphertext)."""


class VaultValidationError(VaultError):
    """Invalid case ID, password policy violation, or expired vault."""


def default_vault_dir() -> Path:
    env_override = os.environ.get("SOC_SHIELD_HOME")
    if env_override:
        return Path(env_override).expanduser().resolve()
    return (Path.home() / ".soc-shield").resolve()


def validate_case_id(case_id: str) -> str:
    """Reject path traversal and unsafe characters (OWASP ASVS V5)."""
    if not isinstance(case_id, str) or not _CASE_ID_RE.match(case_id):
        raise VaultValidationError(
            "Invalid case ID. Use 1-64 characters: ASCII letters, digits, '-' or '_' (must start with alphanumeric)."
        )
    return case_id


def validate_password(password: str, *, allow_weak: bool = False) -> None:
    if not password:
        raise VaultValidationError("Password must not be empty.")
    if not allow_weak and len(password) < MIN_PASSWORD_LEN:
        raise VaultValidationError(
            f"Password must be at least {MIN_PASSWORD_LEN} characters long for production security."
        )


def _derive_key(password: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_BYTES,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def _build_aad(case_id: str, format_version: str = VAULT_FORMAT) -> bytes:
    return f"{format_version}|{case_id}".encode("ascii")


def _restrict_permissions(path: Path) -> None:
    try:
        mode = 0o700 if path.is_dir() else 0o600
        os.chmod(path, mode)
    except OSError:
        pass


@dataclass
class VaultData:
    case_id: str
    created_at: str
    expires_at: str
    forward_map: dict[str, str] = field(default_factory=dict)  # real -> placeholder
    reverse_map: dict[str, str] = field(default_factory=dict)  # placeholder -> real
    counters: dict[str, int] = field(default_factory=dict)

    @classmethod
    def new(cls, case_id: str, retention_days: int = DEFAULT_RETENTION_DAYS) -> VaultData:
        validate_case_id(case_id)
        if retention_days < 1 or retention_days > 3650:
            raise VaultValidationError("retention_days must be between 1 and 3650.")
        now = datetime.now(UTC)
        return cls(
            case_id=case_id,
            created_at=now.isoformat(),
            expires_at=(now + timedelta(days=retention_days)).isoformat(),
        )

    def is_expired(self) -> bool:
        try:
            exp = datetime.fromisoformat(self.expires_at)
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=UTC)
            return datetime.now(UTC) > exp
        except ValueError:
            return True

    def next_counter(self, category: str) -> int:
        val = self.counters.get(category, 0) + 1
        self.counters[category] = val
        return val

    def register(self, real_value: str, placeholder: str) -> None:
        self.forward_map[real_value] = placeholder
        self.reverse_map[placeholder] = real_value

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "forward_map": self.forward_map,
            "reverse_map": self.reverse_map,
            "counters": self.counters,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> VaultData:
        return cls(
            case_id=str(data["case_id"]),
            created_at=str(data["created_at"]),
            expires_at=str(data["expires_at"]),
            forward_map={str(k): str(v) for k, v in data.get("forward_map", {}).items()},
            reverse_map={str(k): str(v) for k, v in data.get("reverse_map", {}).items()},
            counters={str(k): int(v) for k, v in data.get("counters", {}).items()},
        )


def vault_path_for(case_id: str, base_dir: Path | None = None) -> Path:
    safe_id = validate_case_id(case_id)
    root = (base_dir or default_vault_dir()).resolve()
    vaults_root_str = os.path.normpath(str((root / "vaults").resolve()))
    fullpath = os.path.normpath(os.path.join(vaults_root_str, f"{safe_id}.vault.json"))
    # Canonical normpath + prefix containment check against traversal/symlink escapes.
    if not fullpath.startswith(vaults_root_str + os.sep):
        raise VaultValidationError("Resolved vault path escapes vaults directory.")
    candidate = Path(fullpath).resolve()
    if Path(vaults_root_str) not in candidate.parents:
        raise VaultValidationError("Resolved vault path escapes vaults directory.")
    return candidate


def vault_exists(case_id: str, base_dir: Path | None = None) -> bool:
    """Return True if a validated vault file already exists for case_id."""
    return vault_path_for(case_id, base_dir).exists()


def save_vault(
    vault: VaultData,
    password: str,
    base_dir: Path | None = None,
    *,
    allow_weak_password: bool = False,
) -> Path:
    validate_case_id(vault.case_id)
    validate_password(password, allow_weak=allow_weak_password)

    path = vault_path_for(vault.case_id, base_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    _restrict_permissions(path.parent)

    salt = os.urandom(SALT_BYTES)
    nonce = os.urandom(NONCE_BYTES)
    key = _derive_key(password, salt, PBKDF2_ITERATIONS)
    aad = _build_aad(vault.case_id, VAULT_FORMAT)
    plaintext = json.dumps(vault.to_dict(), sort_keys=True, ensure_ascii=False).encode("utf-8")

    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)

    envelope = {
        "format": VAULT_FORMAT,
        "case_id": vault.case_id,
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": PBKDF2_ITERATIONS,
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
    }

    # Atomic write prevents partial/corrupt vault files on crash.
    fd, tmp_name = tempfile.mkstemp(prefix=f".{vault.case_id}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(envelope, fh, indent=2, sort_keys=True)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        _restrict_permissions(tmp_path)
        os.replace(tmp_path, path)
        _restrict_permissions(path)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise

    return path


def load_vault(
    case_id: str,
    password: str,
    base_dir: Path | None = None,
    *,
    allow_expired: bool = False,
) -> VaultData:
    safe_id = validate_case_id(case_id)
    path = vault_path_for(safe_id, base_dir)
    if not path.exists():
        raise VaultError(f"Vault for case '{safe_id}' does not exist.")

    try:
        envelope = json.loads(path.read_text(encoding="utf-8"))
        if envelope.get("format") != VAULT_FORMAT:
            raise VaultError("Unsupported vault format version.")
        iterations = int(envelope["iterations"])
        if iterations < 100_000:
            raise VaultError("Vault KDF iteration count is below minimum safety threshold.")
        salt = base64.b64decode(envelope["salt_b64"])
        nonce = base64.b64decode(envelope["nonce_b64"])
        ciphertext = base64.b64decode(envelope["ciphertext_b64"])
    except (json.JSONDecodeError, KeyError, ValueError, TypeError) as exc:
        raise VaultError(f"Corrupted vault envelope: {exc}") from exc

    key = _derive_key(password, salt, iterations)
    aad = _build_aad(safe_id, VAULT_FORMAT)
    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise VaultAuthError(
            "Decryption failed: wrong password, corrupted vault, or case ID mismatch."
        ) from exc

    data = json.loads(plaintext.decode("utf-8"))
    vault = VaultData.from_dict(data)
    if vault.case_id != safe_id:
        raise VaultAuthError("Decrypted vault case_id does not match requested case.")
    if not allow_expired and vault.is_expired():
        raise VaultValidationError(
            f"Vault for case '{safe_id}' expired on {vault.expires_at} (RGPD retention policy). Purge or review explicitly."
        )
    return vault


def list_cases(base_dir: Path | None = None) -> list[dict[str, Any]]:
    root = (base_dir or default_vault_dir()).resolve()
    vaults_dir = root / "vaults"
    if not vaults_dir.exists():
        return []
    cases: list[dict[str, Any]] = []
    for path in sorted(vaults_dir.glob("*.vault.json")):
        try:
            stat = path.stat()
            meta = json.loads(path.read_text(encoding="utf-8"))
            cases.append(
                {
                    "case_id": meta.get("case_id", path.stem),
                    "size_bytes": stat.st_size,
                    "modified_utc": datetime.fromtimestamp(stat.st_mtime, tz=UTC).isoformat(),
                    "format": meta.get("format", "unknown"),
                }
            )
        except (OSError, ValueError, KeyError):
            cases.append({"case_id": path.name, "size_bytes": 0, "modified_utc": "unknown", "format": "corrupted"})
    return cases


def purge_case(case_id: str, base_dir: Path | None = None) -> bool:
    """Best-effort secure overwrite + deletion of a vault file.

    Note: on modern SSDs/NVMe with wear-leveling, overwrite is best-effort only;
    full-disk encryption (e.g., BitLocker) is required for cryptographic erasure.
    """
    path = vault_path_for(case_id, base_dir)
    if not path.exists():
        return False

    size = path.stat().st_size
    if size > 0:
        with path.open("r+b") as fh:
            fh.seek(0)
            fh.write(os.urandom(size))
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
            fh.seek(0)
            fh.write(b"\x00" * size)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass

    path.unlink()
    return True
