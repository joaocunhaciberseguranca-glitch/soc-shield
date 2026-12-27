"""Deterministic immediate triage engine for Wazuh/OpenSearch JSON, NDJSON, and raw logs.

Runs 100% offline in milliseconds with zero LLM dependency and zero network access.
Produces:
- Risk score (0-100) and severity band (CRITICAL / HIGH / MEDIUM / LOW)
- Top correlated entities (agents/hosts, source IPs, users, rule IDs)
- MITRE ATT&CK tactic/technique hints
- Immediate surgical containment recommendations (Blue Team)
- NIS2 (24h/72h) & RGPD (72h) escalation flags (GRC)
- Draft Sigma YAML candidate ready for local sigma-cli -> wazuh-logtest
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from .json_mode import detect_json_format

# Heuristic mappings: (compiled regex, MITRE ID, label, score_boost, containment_hint)
_SIGNAL_RULES: list[tuple[re.Pattern[str], str, str, int, str]] = [
    (
        re.compile(r"(?i)(?:mimikatz|lsass|sekurlsa|credential dump|ntds\.dit|dcsync)"),
        "T1003",
        "OS Credential Dumping",
        40,
        "Isolar endpoint no EDR/XDR, revogar sessões Kerberos/NTLM e rodar credenciais privilegiadas (PAM).",
    ),
    (
        re.compile(r"(?i)(?:ransom|vssadmin\s+delete\s+shadows|wbadmin\s+delete|bcdedit.*recoveryenabled)"),
        "T1486",
        "Data Encrypted for Impact / Ransomware",
        45,
        "Isolamento de rede imediato do host, congelar partilhas SMB/backups e ativar gabinete de crise IR.",
    ),
    (
        re.compile(r"(?i)(?:powershell.*-enc|encodedcommand|certutil.*urlcache|mshta|rundll32.*http|regsvr32.*/i:)"),
        "T1059.001",
        "Suspicious Script / LOLBin Execution",
        30,
        "Recolher command line completa, árvore de processos e hash do artefacto; bloquear egresso suspeito.",
    ),
    (
        re.compile(r"(?i)(?:failed password|authentication fail|invalid user|logon failure|event.?id.?4625|brute.?force)"),
        "T1110",
        "Brute Force / Credential Access",
        20,
        "Validar origem (allowlist/VPN/MFA), aplicar rate-limit/bloqueio temporário de egresso/ingresso e rever logs de sucesso subsequente.",
    ),
    (
        re.compile(r"(?i)(?:sudo|privilege.?escalation|admin.?group|added to administrators|setuid|event.?id.?4728|event.?id.?4732)"),
        "T1068",
        "Privilege Escalation / Account Modification",
        28,
        "Confirmar ticket de alteração autorizado (change management); se não autorizado, revogar grupo/PAM e sessões ativas.",
    ),
    (
        re.compile(r"(?i)(?:webshell|sql.?injection|union\s+select|\.\./\.\./|cmd=|eval\(|rce|remote code)"),
        "T1190",
        "Exploit Public-Facing Application",
        35,
        "Ativar bloqueio WAF/reverse proxy cirúrgico, preservar logs HTTP e validar integridade de ficheiros web (FIM).",
    ),
    (
        re.compile(r"(?i)(?:exfil|rclone|megacmd|scp\s+.*@|curl\s+-F|large outbound|dns tunnel)"),
        "T1041",
        "Exfiltration Over C2 / Alternate Channel",
        35,
        "Bloquear destino no firewall/SSE/DLP, quantificar volume transferido e avaliar notificação RGPD/NIS2.",
    ),
    (
        re.compile(r"(?i)(?:syscheck|file integrity|checksum changed|modified /etc/|registry.*run\\)"),
        "T1547",
        "Integrity Change / Possible Persistence",
        18,
        "Comparar alteração com baseline/deploy aprovado; preservar cópia forense antes de restaurar.",
    ),
    (
        re.compile(r"(?i)(?:lateral|psexec|wmiexec|winrm|rdp.*new|event.?id.?4624.*type.?3|ssh.*accepted)"),
        "T1021",
        "Remote Services / Lateral Movement Indicator",
        18,
        "Correlacionar origem-destino com matriz de segmentação e privilégios PAM.",
    ),
    (
        re.compile(r"(?i)(?:malware|trojan|virus|beacon|c2|cobalt|meterpreter)"),
        "T1204",
        "Malware / C2 Activity",
        38,
        "Colocar ficheiro em quarentena, isolar host, extrair IoCs e validar presença transversal via Wazuh/OpenSearch.",
    ),
]

_PII_HINT_RE = re.compile(r"(?i)\b(?:nif|nipc|iban|cc|citizen|dados pessoais|pii|rgpd|gdpr|email|salary|health|saude)\b")


def _nested_get(obj: dict[str, Any], path: str) -> Any:
    cur: Any = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _extract_events(text: str, fmt: str) -> list[dict[str, Any]]:
    if fmt == "json":
        parsed = json.loads(text)
        if isinstance(parsed, list):
            return [x for x in parsed if isinstance(x, dict)]
        if isinstance(parsed, dict):
            # Support raw OpenSearch _search responses automatically.
            hits = _nested_get(parsed, "hits.hits")
            if isinstance(hits, list):
                out = []
                for h in hits:
                    if isinstance(h, dict) and isinstance(h.get("_source"), dict):
                        out.append(h["_source"])
                if out:
                    return out
            return [parsed]
        return []

    if fmt == "ndjson":
        events: list[dict[str, Any]] = []
        for line in text.splitlines():
            s = line.strip()
            if not s:
                continue
            obj = json.loads(s)
            if isinstance(obj, dict):
                events.append(obj)
        return events

    # Raw text: treat each non-empty line as one lightweight event
    return [{"full_log": ln.strip()} for ln in text.splitlines() if ln.strip()]


@dataclass
class TriageResult:
    format_detected: str
    event_count: int
    risk_score: int
    severity: str
    mitre_techniques: list[dict[str, Any]] = field(default_factory=list)
    top_agents: list[dict[str, Any]] = field(default_factory=list)
    top_src_ips: list[dict[str, Any]] = field(default_factory=list)
    top_users: list[dict[str, Any]] = field(default_factory=list)
    top_rules: list[dict[str, Any]] = field(default_factory=list)
    containment_actions: list[str] = field(default_factory=list)
    compliance_flags: list[str] = field(default_factory=list)
    sigma_draft: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "format_detected": self.format_detected,
            "event_count": self.event_count,
            "risk_score": self.risk_score,
            "severity": self.severity,
            "mitre_techniques": self.mitre_techniques,
            "top_agents": self.top_agents,
            "top_src_ips": self.top_src_ips,
            "top_users": self.top_users,
            "top_rules": self.top_rules,
            "containment_actions": self.containment_actions,
            "compliance_flags": self.compliance_flags,
            "sigma_draft": self.sigma_draft,
        }


def _top_list(counter: Counter[str], limit: int = 8) -> list[dict[str, Any]]:
    return [{"value": k, "count": v} for k, v in counter.most_common(limit)]


def _build_sigma_draft(
    severity: str,
    mitre_ids: list[str],
    top_rules: list[dict[str, Any]],
) -> str:
    level_map = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
    sigma_level = level_map.get(severity, "medium")
    tags = "\n".join(f"  - attack.{m.lower()}" for m in mitre_ids[:5]) if mitre_ids else "  - attack.t1078"
    rule_ids = [r["value"].split(" ")[0] for r in top_rules[:3] if r["value"]]
    rule_clause = (
        "\n    rule.id:\n" + "\n".join(f"      - '{rid}'" for rid in rule_ids)
        if rule_ids
        else "\n    # Ajustar seleção com campos reais (source.ip / process.command_line / rule.id)"
    )
    return (
        "title: SOC-Shield Candidate Detection (Review & Tune Before Production)\n"
        "status: experimental\n"
        "description: Rascunho gerado localmente pela triagem imediata. Validar em staging com sigma-cli e wazuh-logtest.\n"
        "logsource:\n"
        "  product: linux_or_windows\n"
        "  service: wazuh\n"
        "detection:\n"
        "  selection:"
        f"{rule_clause}\n"
        "  condition: selection\n"
        "falsepositives:\n"
        "  - Atividades administrativas autorizadas ou scripts de manutenção programados\n"
        f"level: {sigma_level}\n"
        "tags:\n"
        f"{tags}\n"
    )


def analyze_immediate(text: str, *, format_hint: str = "auto") -> TriageResult:
    """Run immediate deterministic triage on Wazuh/OpenSearch JSON, NDJSON, or raw logs."""
    fmt = format_hint if format_hint != "auto" else detect_json_format(text)
    try:
        events = _extract_events(text, fmt)
    except json.JSONDecodeError:
        fmt = "text"
        events = _extract_events(text, "text")

    agents: Counter[str] = Counter()
    src_ips: Counter[str] = Counter()
    users: Counter[str] = Counter()
    rules: Counter[str] = Counter()
    mitre_hits: dict[str, dict[str, Any]] = {}
    containment: list[str] = []
    seen_containment: set[str] = set()

    max_rule_level = 0
    signal_score = 0
    pii_suspected = False

    for ev in events:
        agent_name = _nested_get(ev, "agent.name") or _nested_get(ev, "host.name")
        if agent_name:
            agents[str(agent_name)] += 1

        src_ip = _nested_get(ev, "data.srcip") or _nested_get(ev, "source.ip") or ev.get("srcip")
        if src_ip:
            src_ips[str(src_ip)] += 1

        user = (
            _nested_get(ev, "data.srcuser")
            or _nested_get(ev, "data.dstuser")
            or _nested_get(ev, "user.name")
            or ev.get("user")
            or ev.get("srcuser")
            or ev.get("dstuser")
        )
        if user and isinstance(user, str):
            users[user] += 1

        rule_id = _nested_get(ev, "rule.id") or ev.get("event")
        rule_desc = _nested_get(ev, "rule.description") or ""
        if rule_id is not None:
            label = f"{rule_id} ({rule_desc[:45]})" if rule_desc else str(rule_id)
            rules[label] += 1

        raw_level = _nested_get(ev, "rule.level")
        if raw_level is not None:
            try:
                lvl = int(raw_level)
                max_rule_level = max(max_rule_level, lvl)
            except (TypeError, ValueError):
                pass
        else:
            sev_str = str(ev.get("severity", "")).lower()
            sev_map = {"critical": 14, "high": 12, "medium": 8, "low": 4}
            if sev_map.get(sev_str, 0) > max_rule_level:
                max_rule_level = sev_map[sev_str]

        # Existing MITRE tags in Wazuh alert
        mitre_ids = _nested_get(ev, "rule.mitre.id")
        mitre_tactics = _nested_get(ev, "rule.mitre.tactic")
        if isinstance(mitre_ids, list):
            for idx, mid in enumerate(mitre_ids):
                mid_s = str(mid)
                tactic = (
                    str(mitre_tactics[idx])
                    if isinstance(mitre_tactics, list) and idx < len(mitre_tactics)
                    else "Wazuh MITRE tag"
                )
                entry = mitre_hits.setdefault(mid_s, {"id": mid_s, "name": tactic, "count": 0, "source": "wazuh"})
                entry["count"] += 1

        # Build searchable text blob from event for deterministic heuristic matching
        blob = json.dumps(ev, ensure_ascii=False)
        if _PII_HINT_RE.search(blob):
            pii_suspected = True

        for regex, mid, label, boost, hint in _SIGNAL_RULES:
            if regex.search(blob):
                entry = mitre_hits.setdefault(mid, {"id": mid, "name": label, "count": 0, "source": "heuristic"})
                entry["count"] += 1
                signal_score = max(signal_score, boost)
                if hint not in seen_containment:
                    seen_containment.add(hint)
                    containment.append(hint)

    # Compute final bounded Risk Score (0-100)
    wazuh_score = min(65, max_rule_level * 4) if max_rule_level > 0 else 0
    volume_bonus = min(15, 5 if len(events) >= 10 else (10 if len(events) >= 50 else 0))
    if len(events) >= 50:
        volume_bonus = 10
    elif len(events) >= 10:
        volume_bonus = 5
    else:
        volume_bonus = 0

    risk_score = min(100, max(wazuh_score + (signal_score // 2), signal_score) + volume_bonus)
    if risk_score >= 75:
        severity = "CRITICAL"
    elif risk_score >= 50:
        severity = "HIGH"
    elif risk_score >= 25:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    if not containment:
        containment.append(
            "Validar contexto no SIEM/OpenSearch, confirmar se existe alteração autorizada e preservar evidência antes de qualquer ação disruptiva."
        )

    compliance_flags: list[str] = []
    if severity in ("CRITICAL", "HIGH"):
        compliance_flags.append(
            "NIS2 (Art. 23.º): Avaliar obrigatoriedade de Alerta Inicial em até 24h e Notificação de Incidente em até 72h ao CSIRT/CNCS."
        )
    if pii_suspected:
        compliance_flags.append(
            "RGPD (Art. 33.º): Possíveis indicadores de dados pessoais detetados — confirmar exposição com DPO/EPD (prazo de 72h à CNPD se houver violação)."
        )
    if not compliance_flags:
        compliance_flags.append(
            "Sem gatilhos automáticos de escalonamento NIS2/RGPD detetados. Manter registo em auditoria interna e rever contexto."
        )

    mitre_sorted = sorted(mitre_hits.values(), key=lambda x: (-x["count"], x["id"]))
    top_rules_list = _top_list(rules)

    return TriageResult(
        format_detected=fmt,
        event_count=len(events),
        risk_score=risk_score,
        severity=severity,
        mitre_techniques=mitre_sorted,
        top_agents=_top_list(agents),
        top_src_ips=_top_list(src_ips),
        top_users=_top_list(users),
        top_rules=top_rules_list,
        containment_actions=containment,
        compliance_flags=compliance_flags,
        sigma_draft=_build_sigma_draft(severity, [m["id"] for m in mitre_sorted], top_rules_list),
    )
