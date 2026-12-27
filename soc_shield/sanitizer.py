"""Deterministic, reversible sanitization and offline rehydration engine.

Security invariants:
1. Irreversible secrets (private keys, JWTs, API keys, passwords, auth headers)
   are NEVER stored in the encrypted vault.
2. Reversible technical indicators (IPs, domains, URLs, emails, hashes, MACs,
   user paths, validated IBAN/NIF, custom terms) map deterministically within a
   single case so SOC correlation remains intact.
3. Rehydration replaces placeholders longest-first and recognizes both defanged
   ('[.]') and normal ('.') forms of '.example' domain placeholders.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from . import patterns as pat
from .vault import VaultData


@dataclass
class SanitizeStats:
    redacted_secrets: int = 0
    reversible_replacements: dict[str, int] = field(default_factory=dict)

    def bump(self, category: str) -> None:
        self.reversible_replacements[category] = self.reversible_replacements.get(category, 0) + 1


class Sanitizer:
    def __init__(
        self,
        vault: VaultData,
        custom_terms_path: Path | None = None,
    ) -> None:
        self.vault = vault
        self.literals, self.custom_regexes = pat.load_custom_terms(custom_terms_path)
        self.secret_counter = 0

    def _next_secret_tag(self, kind: str, stats: SanitizeStats) -> str:
        self.secret_counter += 1
        stats.redacted_secrets += 1
        return f"<REDACTED_{kind}_{self.secret_counter:02d}>"

    def _get_or_create(
        self,
        real_value: str,
        category: str,
        builder: Callable[[int], str],
        stats: SanitizeStats,
        *,
        normalize_key: bool = False,
    ) -> str:
        key = real_value.lower() if normalize_key else real_value
        existing = self.vault.forward_map.get(key)
        if existing is not None:
            stats.bump(category)
            return existing
        idx = self.vault.next_counter(category)
        placeholder = builder(idx)
        self.vault.register(key, placeholder)
        stats.bump(category)
        return placeholder

    def _map_ipv4(self, value: str, stats: SanitizeStats) -> str:
        if pat.is_placeholder_ip(value):
            return value
        addr = pat.is_valid_ipv4(value)
        if addr is None:
            return value
        if addr.is_loopback:
            return value
        if addr.is_private or addr.is_link_local or addr.is_unspecified:
            def build_int(idx: int) -> str:
                bucket = (idx // 254) % 3
                host = (idx % 254) + 1
                return f"10.255.{bucket}.{host}"
            return self._get_or_create(value, "IP_INT", build_int, stats)
        if addr.is_multicast:
            return value
        def build_pub(idx: int) -> str:
            bucket = (idx // 254) % len(pat.DOC_IPV4_PREFIXES)
            host = (idx % 254) + 1
            return f"{pat.DOC_IPV4_PREFIXES[bucket]}{host}"
        return self._get_or_create(value, "IP_PUB", build_pub, stats)

    def _map_ipv6(self, value: str, stats: SanitizeStats) -> str:
        if pat.is_placeholder_ip(value):
            return value
        addr = pat.is_valid_ipv6(value)
        if addr is None:
            return value
        if addr == ipaddress.IPv6Address("::1"):
            return value
        return self._get_or_create(
            value,
            "IPV6",
            lambda idx: f"2001:db8::{idx:x}",
            stats,
            normalize_key=True,
        )

    def _map_domain(self, domain: str, stats: SanitizeStats, *, defang: bool = True) -> str:
        low = domain.lower()
        if low.endswith(".example") or low == "example":
            return domain
        def build_dom(idx: int) -> str:
            return f"dom-{idx:02d}.example"
        mapped = self._get_or_create(low, "DOMAIN", build_dom, stats, normalize_key=True)
        return mapped.replace(".", "[.]") if defang else mapped

    def sanitize_text(self, text: str) -> tuple[str, SanitizeStats]:
        stats = SanitizeStats()
        out = text

        # 1. Irreversible secrets first (never persisted in vault)
        out = pat.PEM_PRIVATE_KEY_RE.sub(
            lambda _m: self._next_secret_tag("PRIVATE_KEY", stats), out
        )
        out = pat.JWT_RE.sub(
            lambda _m: self._next_secret_tag("JWT", stats), out
        )
        out = pat.KNOWN_SECRET_TOKEN_RE.sub(
            lambda _m: self._next_secret_tag("SECRET", stats), out
        )
        out = pat.AUTH_HEADER_RE.sub(
            lambda m: f"{m.group(1)}{self._next_secret_tag('SECRET', stats)}", out
        )
        out = pat.KV_SECRET_RE.sub(
            lambda m: (
                m.group(0)
                if m.group(2).startswith("<REDACTED_")
                else f"{m.group(1)}{self._next_secret_tag('SECRET', stats)}"
            ),
            out,
        )

        # 2. URLs (defang scheme + mask host + drop query values)
        def _sub_url(m: re.Match[str]) -> str:
            raw = m.group(0)
            try:
                parsed = urlsplit(raw)
            except ValueError:
                return self._next_secret_tag("SECRET", stats)
            scheme = parsed.scheme.lower().replace("http", "hxxp").replace("ftp", "fxp")
            host = parsed.hostname or ""
            if not host:
                return raw
            if host.lower().endswith(".example"):
                return raw
            if pat.is_valid_ipv4(host):
                masked_host = self._map_ipv4(host, stats)
            else:
                masked_host = self._map_domain(host, stats, defang=True)
            port_part = f":{parsed.port}" if parsed.port else ""
            path_part = parsed.path or ""
            query_part = "?<QUERY_REDACTED>" if parsed.query else ""
            return f"{scheme}://{masked_host}{port_part}{path_part}{query_part}"

        out = pat.URL_RE.sub(_sub_url, out)

        # 3. Emails
        def _sub_email(m: re.Match[str]) -> str:
            raw = m.group(0)
            if raw.lower().endswith(".example"):
                return raw
            return self._get_or_create(
                raw,
                "EMAIL",
                lambda idx: f"user-{idx:02d}@org-{idx:02d}.example",
                stats,
                normalize_key=True,
            )

        out = pat.EMAIL_RE.sub(_sub_email, out)

        # 4. Windows / POSIX user profile paths
        def _sub_win_user(m: re.Match[str]) -> str:
            user = m.group(2)
            if user.startswith("USER_"):
                return m.group(0)
            ph = self._get_or_create(
                user, "USER", lambda idx: f"USER_{idx:02d}", stats, normalize_key=True
            )
            return f"{m.group(1)}{ph}"

        def _sub_posix_user(m: re.Match[str]) -> str:
            user = m.group(2)
            if user.startswith("USER_"):
                return m.group(0)
            ph = self._get_or_create(
                user, "USER", lambda idx: f"USER_{idx:02d}", stats, normalize_key=True
            )
            return f"{m.group(1)}{ph}"

        out = pat.WIN_USER_PATH_RE.sub(_sub_win_user, out)
        out = pat.POSIX_USER_PATH_RE.sub(_sub_posix_user, out)

        # 6. IBAN (validated mod-97)
        def _sub_iban(m: re.Match[str]) -> str:
            raw = m.group(0)
            if not pat.is_valid_iban(raw):
                return raw
            return self._get_or_create(
                raw.replace(" ", "").upper(),
                "IBAN",
                lambda idx: f"IBAN_ANON_{idx:02d}",
                stats,
            )

        out = pat.IBAN_RE.sub(_sub_iban, out)

        # 7. Labeled Portuguese NIF (validated mod-11)
        def _sub_nif(m: re.Match[str]) -> str:
            prefix, digits = m.group(1), m.group(2)
            if not pat.is_valid_pt_nif(digits):
                return m.group(0)
            ph = self._get_or_create(
                digits, "NIF", lambda idx: f"NIF_ANON_{idx:02d}", stats
            )
            return f"{prefix}{ph}"

        out = pat.PT_NIF_LABELED_RE.sub(_sub_nif, out)

        # 8. Portuguese phone numbers
        out = pat.PT_PHONE_RE.sub(
            lambda m: self._get_or_create(
                re.sub(r"[ -]", "", m.group(0)),
                "PHONE",
                lambda idx: f"PHONE_ANON_{idx:02d}",
                stats,
            ),
            out,
        )

        # 9. File hashes (longest first)
        out = pat.SHA256_RE.sub(
            lambda m: self._get_or_create(
                m.group(0).lower(), "HASH_SHA256", lambda idx: f"HASH_SHA256_{idx:02d}", stats
            ),
            out,
        )
        out = pat.SHA1_RE.sub(
            lambda m: self._get_or_create(
                m.group(0).lower(), "HASH_SHA1", lambda idx: f"HASH_SHA1_{idx:02d}", stats
            ),
            out,
        )
        out = pat.MD5_RE.sub(
            lambda m: self._get_or_create(
                m.group(0).lower(), "HASH_MD5", lambda idx: f"HASH_MD5_{idx:02d}", stats
            ),
            out,
        )

        # 10. MAC addresses
        out = pat.MAC_RE.sub(
            lambda m: self._get_or_create(
                m.group(0).lower(), "MAC", lambda idx: f"MAC_ADDR_{idx:02d}", stats
            ),
            out,
        )

        # 11. IPv6 & IPv4
        out = pat.IPV6_RE.sub(lambda m: self._map_ipv6(m.group(0), stats), out)
        out = pat.IPV4_RE.sub(lambda m: self._map_ipv4(m.group(0), stats), out)

        # 12. Bare domains (skip placeholders and common code/log extensions)
        out = pat.BARE_DOMAIN_RE.sub(
            lambda m: self._map_domain(m.group(0), stats, defang=True), out
        )

        # 13. Custom local blocklist terms (AFTER URLs/emails/domains to avoid breaking structured tokens)
        for literal in self.literals:
            pattern = re.compile(re.escape(literal), re.IGNORECASE)
            def _sub_lit(m: re.Match[str], _lit: str = literal) -> str:
                return self._get_or_create(
                    _lit,
                    "CUSTOM_TERM",
                    lambda idx: f"CUSTOM_TERM_{idx:02d}",
                    stats,
                    normalize_key=True,
                )
            out = pattern.sub(_sub_lit, out)

        for cre in self.custom_regexes:
            def _sub_cre(m: re.Match[str]) -> str:
                val = m.group(0)
                if val.startswith(("<REDACTED_", "CUSTOM_TERM_")):
                    return val
                return self._get_or_create(
                    val,
                    "CUSTOM_TERM",
                    lambda idx: f"CUSTOM_TERM_{idx:02d}",
                    stats,
                    normalize_key=True,
                )
            out = cre.sub(_sub_cre, out)

        return out, stats


def rehydrate_text(text: str, vault: VaultData) -> tuple[str, int]:
    """Restore real values locally from an encrypted vault.

    Replaces longest placeholders first and handles both defanged ('[.]') and
    normal ('.') forms of '.example' domain placeholders.
    """
    replacements: list[tuple[str, str]] = []
    for placeholder, real_value in vault.reverse_map.items():
        replacements.append((placeholder, real_value))
        if placeholder.endswith(".example"):
            defanged = placeholder.replace(".", "[.]")
            if defanged != placeholder:
                replacements.append((defanged, real_value))

    # Longest placeholder first prevents partial substitution (e.g. _1 inside _10).
    replacements.sort(key=lambda pair: len(pair[0]), reverse=True)

    out = text
    total = 0
    for ph, real in replacements:
        count = out.count(ph)
        if count > 0:
            out = out.replace(ph, real)
            total += count
    return out, total
