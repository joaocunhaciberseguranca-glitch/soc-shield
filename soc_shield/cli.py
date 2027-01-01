"""Command-line interface for soc-shield (local-only, zero network access).

Exit codes:
  0  Success (and inspection passed, if applicable)
  1  Operational / validation / crypto error
  2  Policy / leak-detection gate failed (do NOT send output to cloud LLM)
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import sys
from pathlib import Path

from . import __version__
from .audit import append_audit_event, default_audit_path, verify_audit_chain
from .inspector import inspect_text
from .json_mode import detect_json_format, rehydrate_json_text, sanitize_json_text
from .sanitizer import Sanitizer, rehydrate_text
from .triage import analyze_immediate
from .vault import (
    DEFAULT_RETENTION_DAYS,
    VaultData,
    VaultError,
    default_vault_dir,
    list_cases,
    load_vault,
    purge_case,
    save_vault,
    vault_path_for,
)

TERMS_TEMPLATE = """# soc-shield custom_terms.txt (keep this file strictly LOCAL / outside cloud workspaces)
# One entry per line. Lines starting with '#' are ignored.
# Literal terms are matched case-insensitively (longest first).
# Prefix with 'regex:' for custom regular expressions.
#
# Examples (replace with your institution's real values):
# Servico-Critico-Alpha
# SRV-DC-PROD-01
# regex:\\bPORT-[A-Z0-9]{4,8}\\b
"""


def _read_input(path_str: str | None) -> str:
    if path_str is None or path_str == "-":
        return sys.stdin.read()
    return Path(path_str).read_text(encoding="utf-8")


def _write_output(text: str, path_str: str | None, *, restrict_perms: bool = False) -> None:
    if path_str is None or path_str == "-":
        sys.stdout.write(text)
        return
    out_path = Path(path_str)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(text, encoding="utf-8", newline="\n")
    if restrict_perms and os.name == "posix":
        try:
            out_path.chmod(0o600)
        except OSError:
            return


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _prompt_password(confirm: bool = False) -> str:
    # Optional env var strictly for non-interactive automated tests only.
    env_pw = os.environ.get("SOC_SHIELD_PASSWORD")
    if env_pw is not None:
        return env_pw
    pw = getpass.getpass("Vault password (not echoed): ")
    if confirm:
        pw2 = getpass.getpass("Confirm vault password: ")
        if pw != pw2:
            raise VaultError("Passwords do not match.")
    return pw


def _cmd_sanitize(args: argparse.Namespace) -> int:
    base_dir = Path(args.home).resolve() if args.home else default_vault_dir()
    audit_path = default_audit_path(base_dir)
    terms_path = Path(args.terms) if args.terms else None

    raw = _read_input(args.input)
    vault_file = vault_path_for(args.case, base_dir)
    creating = not vault_file.exists()
    password = _prompt_password(confirm=creating and not args.no_confirm)

    if creating:
        vault = VaultData.new(args.case, retention_days=args.retention_days)
    else:
        vault = load_vault(args.case, password, base_dir)

    sanitizer = Sanitizer(vault, custom_terms_path=terms_path)
    fmt = args.format
    if fmt == "auto":
        fmt = detect_json_format(raw, args.input)

    if fmt in ("json", "ndjson"):
        try:
            sanitized, stats = sanitize_json_text(
                raw, sanitizer, mode=fmt, pretty=not args.compact
            )
        except json.JSONDecodeError as exc:
            sys.stderr.write(f"[FORMAT ERROR] Invalid {fmt.upper()} input: {exc}\n")
            return 1
    else:
        sanitized, stats = sanitizer.sanitize_text(raw)

    report = inspect_text(sanitized, custom_terms_path=terms_path, strict=args.strict)

    if args.strict and not report.passed:
        if not args.no_audit:
            append_audit_event(
                audit_path,
                event="sanitize",
                case_id=args.case,
                status="BLOCKED_LEAK_DETECTED",
                details={
                    "findings": len(report.findings),
                    "redacted_secrets": stats.redacted_secrets,
                },
            )
        sys.stderr.write(
            f"[BLOCKED] Residual sensitive patterns detected ({len(report.findings)} finding(s)). "
            "Output NOT written due to --strict.\n"
        )
        for f in report.findings:
            sys.stderr.write(f"  - [{f.severity}] line {f.line_no} {f.category}: {f.excerpt}\n")
        return 2

    save_vault(vault, password, base_dir)
    _write_output(sanitized, args.output)

    if not args.no_audit:
        append_audit_event(
            audit_path,
            event="sanitize",
            case_id=args.case,
            status="OK" if report.passed else "WARN_RESIDUAL_FINDINGS",
            details={
                "format": fmt,
                "sanitized_sha256": _sha256_text(sanitized),
                "redacted_secrets": stats.redacted_secrets,
                "reversible_counts": stats.reversible_replacements,
                "inspection_findings": len(report.findings),
            },
        )

    if args.output and args.output != "-":
        summary = (
            f"[OK] Case '{args.case}' sanitized ({fmt}) -> {args.output}\n"
            f"     Secrets redacted (irreversible): {stats.redacted_secrets}\n"
            f"     Reversible replacements: {json.dumps(stats.reversible_replacements, sort_keys=True)}\n"
            f"     Pre-flight inspection: {'PASS' if report.passed else 'CHECK REQUIRED'} "
            f"({len(report.findings)} finding(s))\n"
            f"     Output SHA-256: {_sha256_text(sanitized)}\n"
        )
        sys.stderr.write(summary)

    return 0 if report.passed else 2


def _cmd_inspect(args: argparse.Namespace) -> int:
    terms_path = Path(args.terms) if args.terms else None
    text = _read_input(args.input)
    report = inspect_text(text, custom_terms_path=terms_path, strict=args.strict)

    if args.json:
        sys.stdout.write(json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n")
    else:
        status = "PASS" if report.passed else "FAIL"
        sys.stdout.write(f"[INSPECT] Status: {status} | Findings: {len(report.findings)}\n")
        for f in report.findings:
            sys.stdout.write(f"  - [{f.severity}] line {f.line_no} {f.category}: {f.excerpt}\n")
        if report.placeholder_counts:
            sys.stdout.write(
                f"  Placeholders detected: {json.dumps(report.placeholder_counts, sort_keys=True)}\n"
            )
    return 0 if report.passed else 2


def _cmd_rehydrate(args: argparse.Namespace) -> int:
    base_dir = Path(args.home).resolve() if args.home else default_vault_dir()
    audit_path = default_audit_path(base_dir)
    text = _read_input(args.input)
    password = _prompt_password(confirm=False)
    vault = load_vault(args.case, password, base_dir, allow_expired=args.allow_expired)

    fmt = args.format
    if fmt == "auto":
        fmt = detect_json_format(text, args.input)

    if fmt in ("json", "ndjson"):
        try:
            restored, count = rehydrate_json_text(
                text, vault, mode=fmt, pretty=not args.compact
            )
        except json.JSONDecodeError as exc:
            sys.stderr.write(f"[FORMAT ERROR] Invalid {fmt.upper()} input: {exc}\n")
            return 1
    else:
        restored, count = rehydrate_text(text, vault)
    _write_output(restored, args.output, restrict_perms=True)

    if not args.no_audit:
        append_audit_event(
            audit_path,
            event="rehydrate",
            case_id=args.case,
            status="OK",
            details={
                "restored_count": count,
                "output_sha256": _sha256_text(restored),
            },
        )

    if args.output and args.output != "-":
        sys.stderr.write(
            f"[OK] Case '{args.case}' rehydrated -> {args.output} ({count} substitution(s))\n"
        )
    return 0


def _cmd_list_cases(args: argparse.Namespace) -> int:
    base_dir = Path(args.home).resolve() if args.home else default_vault_dir()
    cases = list_cases(base_dir)
    if args.json:
        sys.stdout.write(json.dumps(cases, indent=2) + "\n")
        return 0
    if not cases:
        sys.stdout.write("No encrypted cases found.\n")
        return 0
    for c in cases:
        sys.stdout.write(
            f"- {c['case_id']} | {c['size_bytes']} bytes | modified {c['modified_utc']} | {c['format']}\n"
        )
    return 0


def _cmd_purge_case(args: argparse.Namespace) -> int:
    base_dir = Path(args.home).resolve() if args.home else default_vault_dir()
    audit_path = default_audit_path(base_dir)
    if not args.confirm:
        sys.stderr.write("Refusing to purge without --confirm flag.\n")
        return 1
    removed = purge_case(args.case, base_dir)
    if not args.no_audit:
        append_audit_event(
            audit_path,
            event="purge_case",
            case_id=args.case,
            status="OK" if removed else "NOT_FOUND",
            details={},
        )
    if removed:
        sys.stdout.write(f"[OK] Vault for case '{args.case}' overwritten and deleted.\n")
        return 0
    sys.stderr.write(f"[INFO] Vault for case '{args.case}' not found.\n")
    return 1


def _cmd_audit_verify(args: argparse.Namespace) -> int:
    base_dir = Path(args.home).resolve() if args.home else default_vault_dir()
    audit_path = default_audit_path(base_dir)
    ok, _count, msg = verify_audit_chain(audit_path)
    sys.stdout.write(f"[AUDIT] {'OK' if ok else 'TAMPERED'}: {msg}\n")
    return 0 if ok else 2


def _cmd_gen_terms(args: argparse.Namespace) -> int:
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(TERMS_TEMPLATE, encoding="utf-8", newline="\n")
    sys.stdout.write(f"[OK] Custom terms template written to {out}\n")
    return 0


def _format_triage_summary(result) -> str:
    sep = "=" * 72
    sub = "-" * 72
    lines = [
        sep,
        "  SOC-SHIELD TRIAGEM IMEDIATA (LOCAL / OFFLINE)",
        sep,
        f"  Severidade : {result.severity}   |   Risk Score : {result.risk_score}/100",
        f"  Eventos    : {result.event_count}   |   Formato    : {result.format_detected}",
        sub,
        "  MITRE ATT&CK:",
    ]
    if result.mitre_techniques:
        for m in result.mitre_techniques:
            lines.append(f"    - {m['id']:<12} {m['name']} (x{m['count']}, {m['source']})")
    else:
        lines.append("    - Nenhum indicador MITRE detetado.")

    def _add_section(title: str, items: list[dict]) -> None:
        lines.append(sub)
        lines.append(f"  {title}:")
        if items:
            for it in items:
                lines.append(f"    - {it['value']} (x{it['count']})")
        else:
            lines.append("    - —")

    _add_section("TOP AGENTES / HOSTS", result.top_agents)
    _add_section("TOP IPs ORIGEM", result.top_src_ips)
    _add_section("TOP UTILIZADORES", result.top_users)
    _add_section("TOP REGRAS", result.top_rules)

    lines.append(sub)
    lines.append("  CONTENÇÃO IMEDIATA RECOMENDADA (BLUE TEAM):")
    for act in result.containment_actions:
        lines.append(f"    * {act}")

    lines.append(sub)
    lines.append("  ALERTAS DE CONFORMIDADE (NIS2 / RGPD):")
    for flag in result.compliance_flags:
        lines.append(f"    ! {flag}")

    lines.append(sep)
    return "\n".join(lines) + "\n"


def _cmd_triage(args: argparse.Namespace) -> int:
    text = _read_input(args.input)
    result = analyze_immediate(text, format_hint=args.format)
    if args.json:
        sys.stdout.write(json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(_format_triage_summary(result))
        if args.sigma:
            sys.stdout.write("\n[SIGMA DRAFT]\n" + result.sigma_draft)
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    from .web import run_server

    base_dir = Path(args.home).resolve() if args.home else default_vault_dir()
    if args.host not in ("127.0.0.1", "localhost"):
        sys.stderr.write(
            "[WARNING] Binding outside loopback (127.0.0.1). Ensure reverse proxy TLS + institutional auth!\n"
        )
    sys.stdout.write(
        f"[OK] Starting SOC-Shield Local Web App on http://{args.host}:{args.port} (vaults: {base_dir})\n"
    )
    run_server(host=args.host, port=args.port, base_dir=base_dir)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="soc-shield",
        description="Local-only deterministic sanitization, leak inspection, and encrypted rehydration CLI.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--home",
        default=None,
        help="Override local vault directory (default: ~/.soc-shield or $SOC_SHIELD_HOME).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_san = sub.add_parser("sanitize", help="Sanitize a file or stdin into a case-scoped encrypted vault.")
    p_san.add_argument("--case", required=True, help="Case identifier (alphanumeric, '-', '_').")
    p_san.add_argument("--in", dest="input", default="-", help="Input file path (default: stdin).")
    p_san.add_argument("--out", dest="output", default="-", help="Output file path (default: stdout).")
    p_san.add_argument("--terms", default=None, help="Path to local custom_terms.txt blocklist.")
    p_san.add_argument(
        "--format",
        choices=("auto", "text", "json", "ndjson"),
        default="auto",
        help="Input/output format (auto detects JSON/NDJSON for Wazuh/SIEM alerts).",
    )
    p_san.add_argument("--compact", action="store_true", help="Minify JSON output instead of pretty-printing.")
    p_san.add_argument("--retention-days", type=int, default=DEFAULT_RETENTION_DAYS, help="Vault retention TTL in days.")
    p_san.add_argument("--strict", action="store_true", help="Fail closed (exit 2, no output) on any inspection finding.")
    p_san.add_argument("--no-confirm", action="store_true", help="Skip password confirmation prompt on new case.")
    p_san.add_argument("--no-audit", action="store_true", help="Disable appending to local audit.jsonl.")
    p_san.set_defaults(func=_cmd_sanitize)

    p_ins = sub.add_parser("inspect", help="Scan sanitized text for residual sensitive data before sharing.")
    p_ins.add_argument("--in", dest="input", default="-", help="Input file path (default: stdin).")
    p_ins.add_argument("--terms", default=None, help="Path to local custom_terms.txt blocklist.")
    p_ins.add_argument("--strict", action="store_true", help="Treat WARNING (high entropy) as blocking failure.")
    p_ins.add_argument("--json", action="store_true", help="Emit JSON report.")
    p_ins.set_defaults(func=_cmd_inspect)

    p_reh = sub.add_parser("rehydrate", help="Restore real values locally from an encrypted case vault.")
    p_reh.add_argument("--case", required=True, help="Case identifier.")
    p_reh.add_argument("--in", dest="input", default="-", help="Input file path (default: stdin).")
    p_reh.add_argument("--out", dest="output", default="-", help="Output file path (default: stdout).")
    p_reh.add_argument(
        "--format",
        choices=("auto", "text", "json", "ndjson"),
        default="auto",
        help="Input/output format (auto detects JSON/NDJSON).",
    )
    p_reh.add_argument("--compact", action="store_true", help="Minify JSON output instead of pretty-printing.")
    p_reh.add_argument("--allow-expired", action="store_true", help="Allow reading an expired vault for authorized audit.")
    p_reh.add_argument("--no-audit", action="store_true", help="Disable appending to local audit.jsonl.")
    p_reh.set_defaults(func=_cmd_rehydrate)

    p_ls = sub.add_parser("list-cases", help="List encrypted local case vaults (metadata only).")
    p_ls.add_argument("--json", action="store_true", help="Emit JSON list.")
    p_ls.set_defaults(func=_cmd_list_cases)

    p_prg = sub.add_parser("purge-case", help="Securely overwrite and delete a case vault.")
    p_prg.add_argument("--case", required=True, help="Case identifier.")
    p_prg.add_argument("--confirm", action="store_true", help="Required confirmation flag.")
    p_prg.add_argument("--no-audit", action="store_true", help="Disable appending to local audit.jsonl.")
    p_prg.set_defaults(func=_cmd_purge_case)

    p_aud = sub.add_parser("audit-verify", help="Verify tamper-evident SHA-256 hash chain of audit.jsonl.")
    p_aud.set_defaults(func=_cmd_audit_verify)

    p_tpl = sub.add_parser("generate-terms-template", help="Create a template custom_terms.txt file.")
    p_tpl.add_argument("--out", default="custom_terms.example.txt", help="Output template path.")
    p_tpl.set_defaults(func=_cmd_gen_terms)

    p_srv = sub.add_parser("serve", help="Run the local production triage & sanitization web application.")
    p_srv.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1 loopback only).")
    p_srv.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080).")
    p_srv.set_defaults(func=_cmd_serve)

    p_tri = sub.add_parser("triage", help="Display a clean human-readable triage summary of JSON/NDJSON/text alerts.")
    p_tri.add_argument("--in", dest="input", default="-", help="Input file path (default: stdin).")
    p_tri.add_argument(
        "--format",
        choices=("auto", "text", "json", "ndjson"),
        default="auto",
        help="Input format (auto detects JSON/NDJSON/text).",
    )
    p_tri.add_argument("--sigma", action="store_true", help="Also print the draft Sigma YAML rule.")
    p_tri.add_argument("--json", action="store_true", help="Emit structured JSON instead of table summary.")
    p_tri.set_defaults(func=_cmd_triage)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except VaultError as exc:
        sys.stderr.write(f"[VAULT ERROR] {exc}\n")
        return 1
    except FileNotFoundError as exc:
        sys.stderr.write(f"[FILE ERROR] {exc}\n")
        return 1
    except KeyboardInterrupt:
        sys.stderr.write("\n[ABORTED]\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
