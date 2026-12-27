#!/usr/bin/env python3
"""Advanced Risk-Driven Wazuh Rule Generator (MITRE ATT&CK / DeTT&CT Layers -> Real Wazuh XML).

Fixes common pitfalls of naive layer-to-XML converters:
1. NEVER mixes L4 (data source %) or L5 (target detection) scores into alert severity!
   Rule severity is driven strictly by L1 (Risk) and L6 (Control Gap).
2. NEVER emits unusable placeholder rules (<match>FRAMEWORK_CHECK_*</match>) or
   generic <if_sid>1002</if_sid> parents.
3. Emits REAL, production-oriented Wazuh XML rules for Windows Eventchannel, AD,
   Sysmon, Linux/FIM, WAF/Web, and DLP/USB logs for high-priority techniques.
4. Validates XML well-formedness automatically before writing output.
5. Generates a Markdown backlog report separating:
   - READY_RULES (implemented real Wazuh XML rules)
   - TELEMETRY_REQUIRED (high-risk techniques needing data sources first)
"""

from __future__ import annotations

import argparse
import json
import sys
# xml.etree is used ONLY to self-validate XML generated in-process (never untrusted external XML)
import xml.etree.ElementTree as ET  # nosec B405
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class RealRuleSpec:
    rule_id: int
    technique_id: str
    default_level: int
    parent_xml: str
    conditions_xml: str
    description: str
    tactic: str
    extra_groups: str
    options_xml: str = ""
    frequency: int | None = None
    timeframe: int | None = None


# Production-oriented detection catalog mapped to the entity's actual L1/L6/L7 priorities
REAL_RULE_CATALOG: list[RealRuleSpec] = [
    # --- WAVE 1: TIER 0 / ACTIVE DIRECTORY / CREDENTIAL ACCESS ---
    RealRuleSpec(
        rule_id=100501,
        technique_id="T1003.001",
        default_level=14,
        parent_xml="    <if_group>sysmon_event_10</if_group>",
        conditions_xml=(
            '    <field name="win.eventdata.targetImage" type="pcre2">(?i)\\\\lsass\\.exe$</field>\n'
            '    <field name="win.eventdata.grantedAccess" type="pcre2">^(0x1010|0x1410|0x1438|0x143a|0x1fffff|0x1f3fff|0x1038)$</field>\n'
            '    <field name="win.eventdata.sourceImage" type="pcre2" negate="yes">(?i)\\\\(MsMpEng|csrss|wininit|services|lsass|svchost|wmiprvse|taskmgr)\\.exe$</field>'
        ),
        description="[T1003.001] Possivel acesso/dump de memoria LSASS (tuning recomendado para AV/EDR local).",
        tactic="credential-access",
        extra_groups="sysmon,tier0,mimikatz,",
    ),
    RealRuleSpec(
        rule_id=100502,
        technique_id="T1003.003",
        default_level=15,
        parent_xml="    <if_group>sysmon_event1|windows_security</if_group>",
        conditions_xml=(
            '    <field name="win.eventdata.commandLine" type="pcre2">(?i)(ntdsutil.*ifm|esentutl.*/y.*ntds\\.dit|vssadmin.*create\\s+shadow|reg\\s+save\\s+hklm\\\\(sam|system|security))</field>'
        ),
        description="[T1003.003] Tentativa de extracao da base NTDS.dit ou hives SAM/SYSTEM/SECURITY.",
        tactic="credential-access",
        extra_groups="ad,tier0,ntds,",
    ),
    RealRuleSpec(
        rule_id=100503,
        technique_id="T1558.003",
        default_level=13,
        parent_xml="    <if_sid>60103</if_sid>",
        conditions_xml=(
            '    <field name="win.system.eventID">^4769$</field>\n'
            '    <field name="win.eventdata.ticketEncryptionType">^0x17$</field>\n'
            '    <field name="win.eventdata.serviceName" type="pcre2" negate="yes">^(krbtgt|.*\\$)$</field>'
        ),
        description="[T1558.003] Possivel Kerberoasting: pedido de ticket TGS RC4 (0x17) para conta de servico.",
        tactic="credential-access",
        extra_groups="ad,kerberos,tier0,",
    ),
    RealRuleSpec(
        rule_id=100504,
        technique_id="T1078.002",
        default_level=12,
        parent_xml="    <if_sid>60103</if_sid>",
        conditions_xml=(
            '    <field name="win.system.eventID">^4728$|^4732$|^4756$</field>\n'
            '    <field name="win.eventdata.targetUserName" type="pcre2">(?i)^(Domain Admins|Enterprise Admins|Schema Admins|Administrators|Backup Operators)$</field>'
        ),
        description="[T1078.002] Utilizador adicionado a grupo privilegiado de dominio (Tier 0).",
        tactic="privilege-escalation",
        extra_groups="ad,tier0,privileged_group,",
    ),
    RealRuleSpec(
        rule_id=100505,
        technique_id="T1136.002",
        default_level=11,
        parent_xml="    <if_sid>60103</if_sid>",
        conditions_xml='    <field name="win.system.eventID">^4720$</field>',
        description="[T1136.002] Nova conta criada no Active Directory (validar ticket de alteracao autorizado).",
        tactic="persistence",
        extra_groups="ad,account_management,",
    ),
    RealRuleSpec(
        rule_id=100506,
        technique_id="T1110.003",
        default_level=10,
        parent_xml="    <if_sid>60122</if_sid>",
        conditions_xml='    <field name="win.system.eventID">^4625$</field>',
        description="[T1110.003] Possivel password spraying / forca bruta: multiplas falhas de logon em janela curta.",
        tactic="credential-access",
        extra_groups="authentication_failures,brute_force,",
        frequency=8,
        timeframe=120,
    ),
    # --- WAVE 2: RANSOMWARE / EXECUTION / DEFENSE EVASION ---
    RealRuleSpec(
        rule_id=100510,
        technique_id="T1490",
        default_level=15,
        parent_xml="    <if_group>sysmon_event1|windows_security</if_group>",
        conditions_xml=(
            '    <field name="win.eventdata.commandLine" type="pcre2">(?i)(vssadmin\\s+delete\\s+shadows|wmic\\s+shadowcopy\\s+delete|wbadmin\\s+delete\\s+(catalog|systemstatebackup)|bcdedit.*(recoveryenabled\\s+no|bootstatuspolicy\\s+ignoreallfailures))</field>'
        ),
        description="[T1490] CRITICO: Comando de eliminacao de backups / shadow copies (indicador forte de ransomware).",
        tactic="impact",
        extra_groups="ransomware,backup,tier0,",
    ),
    RealRuleSpec(
        rule_id=100511,
        technique_id="T1059.001",
        default_level=12,
        parent_xml="    <if_group>windows_powershell</if_group>",
        conditions_xml=(
            '    <field name="win.system.eventID">^4104$</field>\n'
            '    <field name="win.eventdata.scriptBlockText" type="pcre2">(?i)(-(enc|encodedcommand)\\s+[A-Za-z0-9+/=]{20,}|downloadstring\\s*\\(|frombase64string|invoke-expression|\\biex\\b.*(http|new-object)|-nop\\s+-w\\s+hidden)</field>'
        ),
        description="[T1059.001] Execucao suspeita de PowerShell em ScriptBlock (encoded/download/hidden).",
        tactic="execution",
        extra_groups="powershell,lolbin,",
    ),
    RealRuleSpec(
        rule_id=100516,
        technique_id="T1059.001",
        default_level=12,
        parent_xml="    <if_group>sysmon_event1</if_group>",
        conditions_xml=(
            '    <field name="win.eventdata.image" type="pcre2">(?i)\\\\(powershell|pwsh)\\.exe$</field>\n'
            '    <field name="win.eventdata.commandLine" type="pcre2">(?i)(-(enc|encodedcommand)\\s+[A-Za-z0-9+/=]{20,}|downloadstring\\s*\\(|frombase64string|invoke-expression|\\biex\\b.*(http|new-object)|-nop\\s+-w\\s+hidden)</field>'
        ),
        description="[T1059.001] Execucao suspeita de PowerShell via Sysmon Event 1 (encoded/download/hidden).",
        tactic="execution",
        extra_groups="powershell,sysmon,lolbin,",
    ),
    RealRuleSpec(
        rule_id=100512,
        technique_id="T1685",
        default_level=14,
        parent_xml="    <if_group>windows_defender</if_group>",
        conditions_xml='    <field name="win.system.eventID">^5001$|^5007$</field>',
        description="[T1685] Alteracao ou desativacao da protecao Windows Defender / Antivirus.",
        tactic="defense-evasion",
        extra_groups="defender,defense_impairment,",
    ),
    RealRuleSpec(
        rule_id=100513,
        technique_id="T1685.005",
        default_level=13,
        parent_xml="    <if_group>windows_security|windows_system</if_group>",
        conditions_xml='    <field name="win.system.eventID">^1102$|^104$</field>',
        description="[T1685.005] Log de eventos Windows (Security/System) limpo manualmente.",
        tactic="defense-evasion",
        extra_groups="log_clearing,forensics,",
    ),
    RealRuleSpec(
        rule_id=100514,
        technique_id="T1486",
        default_level=14,
        parent_xml="    <if_group>syscheck</if_group>",
        conditions_xml=(
            '    <field name="file" type="pcre2">(?i)(readme[_-]?to[_-]?decrypt|how[_-]?to[_-]?recover|restore[_-]?files|\\.locked$|\\.encrypted$|\\.crypt$)</field>'
        ),
        description="[T1486] FIM: Possivel nota de resgate ou extensao tipica de ransomware criada em disco.",
        tactic="impact",
        extra_groups="ransomware,fim,",
    ),
    RealRuleSpec(
        rule_id=100515,
        technique_id="T1569.002",
        default_level=11,
        parent_xml="    <if_group>windows_system|sysmon_event1</if_group>",
        conditions_xml=(
            '    <field name="win.system.eventID">^7045$</field>\n'
            '    <field name="win.eventdata.serviceName" type="pcre2">(?i)(psexesvc|paexec|csexec|remcom)</field>'
        ),
        description="[T1569.002] Instalacao de servico tipico de execucao remota (PsExec/PAExec/CSExec).",
        tactic="execution",
        extra_groups="lateral_movement,psexec,",
    ),
    # --- WAVE 3: WEB / WAF / DLP / EXFILTRATION (L6 GAPS) ---
    RealRuleSpec(
        rule_id=100520,
        technique_id="T1190",
        default_level=12,
        parent_xml="    <if_group>web|nginx|apache|accesslog</if_group>",
        conditions_xml=(
            '    <match type="pcre2">(?i)(union\\s+select|\\bconcat\\s*\\(|\\.\\./\\.\\./|%2e%2e%2f|/etc/passwd|cmd=|xp_cmdshell|\\$\\{jndi:)</match>'
        ),
        description="[T1190] Possivel tentativa de exploracao web (SQLi/Path Traversal/RCE/JNDI).",
        tactic="initial-access",
        extra_groups="web_attack,owasp,",
    ),
    RealRuleSpec(
        rule_id=100521,
        technique_id="T1505.003",
        default_level=13,
        parent_xml="    <if_group>syscheck</if_group>",
        conditions_xml=(
            '    <field name="file" type="pcre2">(?i)(/var/www/|\\\\inetpub\\\\wwwroot\\\\).*\\.(php|phtml|aspx|asp|jsp|jspx)$</field>'
        ),
        description="[T1505.003] FIM: Novo ficheiro executavel web criado/alterado em webroot (possivel web shell).",
        tactic="persistence",
        extra_groups="webshell,fim,web,",
    ),
    RealRuleSpec(
        rule_id=100522,
        technique_id="T1567.002",
        default_level=12,
        parent_xml="    <if_group>sysmon_event1|syslog</if_group>",
        conditions_xml=(
            '    <match type="pcre2">(?i)\\b(rclone\\s+(copy|sync|move)|megacmd|megasync|azcopy\\s+copy|winscp.*put)\\b</match>'
        ),
        description="[T1567.002] Ferramenta de sincronizacao/exfiltracao cloud detetada (rclone/MEGA/AzCopy).",
        tactic="exfiltration",
        extra_groups="dlp,exfiltration,cloud,",
    ),
    RealRuleSpec(
        rule_id=100523,
        technique_id="T1052.001",
        default_level=12,
        parent_xml="    <if_group>json</if_group>",
        conditions_xml=(
            '    <field name="event">^usb_copy$</field>\n'
            '    <field name="severity">^(high|critical)$</field>'
        ),
        description="[T1052.001] DLP/USB: Copia de ficheiro sensivel para suporte amovivel (verificar quarentena).",
        tactic="exfiltration",
        extra_groups="dlp,usb,rgpd,",
    ),
]


def _risk_to_wazuh_level(score: int, default_level: int) -> int:
    if score >= 5:
        return max(default_level, 14)
    if score == 4:
        return max(min(default_level, 13), 11)
    if score == 3:
        return 9
    if score == 2:
        return 6
    return default_level


def _extract_risk_scores(layers: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Read ONLY L1 (risk) and L6 (control gap) for priority scoring.

    Explicitly ignores L4 (data source %) so telemetry availability is NEVER
    confused with attack risk!
    """
    scores: dict[str, dict[str, Any]] = {}
    for layer in layers:
        name = str(layer.get("name", "")).lower()
        meta_roles = {str(m.get("name", "")).lower(): str(m.get("value", "")).lower() for m in layer.get("metadata", [])}
        papel = meta_roles.get("papel", "")

        is_l1 = papel == "ameaca_base" or name.startswith("l1")
        is_l3 = papel == "estado_atual" or name.startswith("l3")
        is_l6 = papel == "lacunas_controlos" or name.startswith("l6")
        if not (is_l1 or is_l3 or is_l6):
            continue

        for t in layer.get("techniques", []):
            tid = str(t.get("techniqueID", "")).strip()
            if not tid:
                continue
            sc = t.get("score")
            if sc is None:
                continue
            rec = scores.setdefault(tid, {"l1": 0, "l3": None, "l6": 0, "comment": ""})
            if is_l1:
                rec["l1"] = max(rec["l1"], int(sc))
                if not rec["comment"] and t.get("comment"):
                    rec["comment"] = str(t["comment"])
            elif is_l3:
                rec["l3"] = int(sc) if rec["l3"] is None else max(rec["l3"], int(sc))
            elif is_l6:
                rec["l6"] = max(rec["l6"], int(sc))
    return scores


def generate_wazuh_xml(risk_map: dict[str, dict[str, Any]]) -> str:
    lines = [
        "<!-- Generated by soc-shield deploy/generate_wazuh_rules.py -->",
        "<!-- Review, tune false-positives, and validate with /var/ossec/bin/wazuh-logtest before production! -->",
        '<group name="soc_shield_priority,">',
    ]
    for spec in REAL_RULE_CATALOG:
        base_tid = spec.technique_id.split(".")[0]
        rec = risk_map.get(spec.technique_id) or risk_map.get(base_tid) or {}
        l1 = int(rec.get("l1", 0))
        l6 = int(rec.get("l6", 0))
        effective_risk = max(l1, l6)
        level = _risk_to_wazuh_level(effective_risk, spec.default_level) if effective_risk > 0 else spec.default_level

        freq_attrs = ""
        if spec.frequency and spec.timeframe:
            freq_attrs = f' frequency="{spec.frequency}" timeframe="{spec.timeframe}"'

        lines.append(f'  <rule id="{spec.rule_id}" level="{level}"{freq_attrs}>')
        lines.append(spec.parent_xml)
        lines.append(spec.conditions_xml)
        desc_escaped = (
            spec.description.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        )
        lines.append(f"    <description>{desc_escaped}</description>")
        lines.append("    <mitre>")
        lines.append(f"      <id>{spec.technique_id}</id>")
        lines.append("    </mitre>")
        lines.append(f"    <group>soc_shield_priority,{spec.tactic},{spec.extra_groups}</group>")
        lines.append("  </rule>")
    lines.append("</group>")
    xml_text = "\n".join(lines) + "\n"

    # Strict XML well-formedness check on locally generated XML (never untrusted external input)
    ET.fromstring(xml_text)  # nosec B314
    return xml_text


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate real, risk-prioritized Wazuh XML rules from DeTT&CT/MITRE Navigator layers."
    )
    parser.add_argument("--layers", default=None, help="Optional JSON file containing Navigator layers (L1-L7).")
    parser.add_argument("--out-xml", default="local_rules_priority.xml", help="Output Wazuh XML rules path.")
    parser.add_argument("--out-report", default=None, help="Optional Markdown summary report path.")
    args = parser.parse_args()

    risk_map: dict[str, dict[str, Any]] = {}
    if args.layers:
        raw = json.loads(Path(args.layers).read_text(encoding="utf-8"))
        layers = raw if isinstance(raw, list) else [raw]
        risk_map = _extract_risk_scores(layers)

    xml_output = generate_wazuh_xml(risk_map)
    out_xml = Path(args.out_xml)
    out_xml.parent.mkdir(parents=True, exist_ok=True)
    out_xml.write_text(xml_output, encoding="utf-8", newline="\n")
    sys.stdout.write(f"[OK] Validated Wazuh XML written to {out_xml} ({len(REAL_RULE_CATALOG)} real rules)\n")

    if args.out_report:
        implemented = {s.technique_id for s in REAL_RULE_CATALOG} | {
            s.technique_id.split(".")[0] for s in REAL_RULE_CATALOG
        }
        pending = sorted(
            (tid, info)
            for tid, info in risk_map.items()
            if max(info["l1"], info["l6"]) >= 4 and tid not in implemented
        )
        rep = [
            "# Backlog de Regras Wazuh Priorizadas (L1 + L6)",
            "",
            f"- **Regras reais geradas (validadas XML):** {len(REAL_RULE_CATALOG)}",
            f"- **Tecnicas criticas/altas (L1/L6 >= 4) pendentes de telemetria/caso especifico:** {len(pending)}",
            "",
            "## Proximas Tecnicas Prioritarias",
            "| Tecnica | L1 (Risco) | L3 (Atual) | L6 (Lacuna WAF/DLP) |",
            "|---|---|---|---|",
        ]
        for tid, info in pending[:25]:
            l3 = info["l3"] if info["l3"] is not None else "-"
            rep.append(f"| `{tid}` | {info['l1']} | {l3} | {info['l6']} |")
        Path(args.out_report).write_text("\n".join(rep) + "\n", encoding="utf-8", newline="\n")
        sys.stdout.write(f"[OK] Priority backlog report written to {args.out_report}\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
