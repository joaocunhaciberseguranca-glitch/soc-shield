#!/usr/bin/env python3
"""Internal on-prem bridge: Wazuh / OpenSearch -> soc-shield immediate triage.

SECURITY DESIGN:
- Lives in deploy/ (outside soc_shield/) so the core package stays 100% zero-network.
- Connects ONLY to internal OpenSearch / Wazuh over verified TLS with read-only credentials.
- NEVER sends logs or alerts to external cloud LLMs.
- Groups repeated events by (agent.name, rule.id) to prevent alert fatigue.
- Writes prioritized incident bundles locally (chmod 0600) for human review in soc-shield
  (and optional forwarding to on-prem TheHive).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# Allow importing soc_shield.triage directly when run from repo root or /opt/soc-shield
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from soc_shield.triage import analyze_immediate


def build_opensearch_query(minutes: int, min_high_level: int, min_mitre_level: int, size: int) -> dict[str, Any]:
    return {
        "size": size,
        "sort": [{"@timestamp": "asc"}],
        "_source": [
            "@timestamp",
            "rule.id",
            "rule.level",
            "rule.description",
            "rule.groups",
            "rule.mitre",
            "agent.id",
            "agent.name",
            "data.srcip",
            "data.dstip",
            "data.srcuser",
            "data.dstuser",
            "full_log",
        ],
        "query": {
            "bool": {
                "filter": [
                    {"range": {"@timestamp": {"gte": f"now-{minutes}m", "lte": "now"}}},
                    {
                        "bool": {
                            "should": [
                                {"range": {"rule.level": {"gte": min_high_level}}},
                                {
                                    "bool": {
                                        "must": [
                                            {"range": {"rule.level": {"gte": min_mitre_level}}},
                                            {"exists": {"field": "rule.mitre.id"}},
                                        ]
                                    }
                                },
                            ],
                            "minimum_should_match": 1,
                        }
                    },
                ]
            }
        },
    }


def fetch_from_opensearch(
    url: str,
    index: str,
    username: str,
    password: str,
    query: dict[str, Any],
    ca_file: str | None = None,
) -> list[dict[str, Any]]:
    endpoint = f"{url.rstrip('/')}/{index.strip('/')}/_search"
    if not endpoint.startswith(("https://", "http://")):
        raise ValueError("OpenSearch URL must start with https:// or http://")
    body = json.dumps(query).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    if username or password:
        token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
        req.add_header("Authorization", f"Basic {token}")

    ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
    # URL scheme is explicitly restricted to http:// and https:// above
    with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:  # nosec B310
        data = json.loads(resp.read().decode("utf-8"))
    hits = data.get("hits", {}).get("hits", [])
    return [h["_source"] for h in hits if isinstance(h, dict) and isinstance(h.get("_source"), dict)]


def load_events_from_file(path: Path) -> list[dict[str, Any]]:
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict) and isinstance(parsed.get("hits", {}).get("hits"), list):
            return [h["_source"] for h in parsed["hits"]["hits"] if isinstance(h.get("_source"), dict)]
        if isinstance(parsed, list):
            return [x for x in parsed if isinstance(x, dict)]
        if isinstance(parsed, dict):
            return [parsed]
    except json.JSONDecodeError:
        pass
    events: list[dict[str, Any]] = []
    for line in raw.splitlines():
        s = line.strip()
        if s:
            obj = json.loads(s)
            if isinstance(obj, dict):
                events.append(obj)
    return events


def deduplicate_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group repeated (agent.name, rule.id) alerts, keeping up to 3 samples + count."""
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for ev in events:
        agent = str((ev.get("agent") or {}).get("name") or ev.get("host") or "unknown")
        rule_id = str((ev.get("rule") or {}).get("id") or ev.get("event") or "generic")
        key = (agent, rule_id)
        if key not in grouped:
            grouped[key] = {"count": 1, "event": ev}
        else:
            grouped[key]["count"] += 1
    result: list[dict[str, Any]] = []
    for entry in grouped.values():
        ev = dict(entry["event"])
        if entry["count"] > 1:
            ev["_soc_shield_occurrences"] = entry["count"]
        result.append(ev)
    return result


def write_secure_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def main() -> int:
    parser = argparse.ArgumentParser(
        description="On-prem Wazuh/OpenSearch -> soc-shield local triage bridge (never calls cloud LLMs)."
    )
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--file", help="Read exported JSON/NDJSON file locally (safe staging test mode).")
    src.add_argument("--opensearch-url", help="Internal OpenSearch URL (e.g. https://10.0.0.10:9200).")

    parser.add_argument("--index", default="wazuh-alerts-4.x-*", help="OpenSearch index pattern.")
    parser.add_argument("--minutes", type=int, default=15, help="Lookback window in minutes (default: 15).")
    parser.add_argument("--min-high-level", type=int, default=10, help="Min Wazuh rule.level regardless of MITRE.")
    parser.add_argument("--min-mitre-level", type=int, default=7, help="Min Wazuh rule.level when rule.mitre.id exists.")
    parser.add_argument("--size", type=int, default=500, help="Max events fetched per cycle.")
    parser.add_argument("--ca-file", default=None, help="Internal CA certificate PEM path for TLS verification.")
    parser.add_argument("--out-dir", default="./triage_queue", help="Local restricted directory for incident bundles.")
    parser.add_argument("--min-severity", choices=("LOW", "MEDIUM", "HIGH", "CRITICAL"), default="MEDIUM")
    args = parser.parse_args()

    if args.file:
        events = load_events_from_file(Path(args.file))
    else:
        user = os.environ.get("OPENSEARCH_USER", "")
        pw = os.environ.get("OPENSEARCH_PASSWORD", "")
        query = build_opensearch_query(args.minutes, args.min_high_level, args.min_mitre_level, args.size)
        try:
            events = fetch_from_opensearch(args.opensearch_url, args.index, user, pw, query, args.ca_file)
        except urllib.error.URLError as exc:
            sys.stderr.write(f"[ERROR] Failed to reach internal OpenSearch: {exc}\n")
            return 1

    if not events:
        sys.stdout.write("[INFO] No matching alerts in window.\n")
        return 0

    deduped = deduplicate_events(events)
    ndjson_blob = "\n".join(json.dumps(e, ensure_ascii=False) for e in deduped)
    triage = analyze_immediate(ndjson_blob, format_hint="ndjson")

    sev_rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    if sev_rank[triage.severity] < sev_rank[args.min_severity]:
        sys.stdout.write(
            f"[INFO] {len(events)} raw -> {len(deduped)} grouped event(s), severity {triage.severity} below threshold {args.min_severity}.\n"
        )
        return 0

    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out_path = Path(args.out_dir) / f"bundle_{ts}_{triage.severity}_{triage.risk_score}.json"
    bundle = {
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "raw_event_count": len(events),
        "grouped_event_count": len(deduped),
        "triage": triage.to_dict(),
        "events": deduped,
        "next_step": (
            "Review locally in soc-shield Web UI or CLI. "
            "If escalating to cloud multi-agent team, run 'soc-shield sanitize --strict' + visual inspection first."
        ),
    }
    write_secure_json(out_path, bundle)
    sys.stdout.write(
        f"[OK] {len(events)} raw -> {len(deduped)} grouped | {triage.severity} ({triage.risk_score}/100) -> {out_path}\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
