#!/usr/bin/env python3
"""Map indicators/events to Pyramid of Pain tiers and MITRE ATT&CK context."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import Any

PYRAMID_TIERS: dict[str, dict[str, Any]] = {
    "hash": {
        "label": "Hash Values",
        "rank": 1,
        "pain": "Trivial",
        "priority": "P4 - Low",
        "action": "Block hash in EDR/allow-deny lists; expect rapid rotation.",
    },
    "ip": {
        "label": "IP Addresses",
        "rank": 2,
        "pain": "Easy",
        "priority": "P3 - Medium",
        "action": "Apply firewall/egress rule and check recent connections.",
    },
    "domain": {
        "label": "Domain Names",
        "rank": 3,
        "pain": "Simple",
        "priority": "P3 - Medium",
        "action": "Sinkhole/block at DNS/proxy and inspect related subdomains.",
    },
    "artifact": {
        "label": "Host / Network Artifacts",
        "rank": 4,
        "pain": "Annoying",
        "priority": "P2 - High",
        "action": "Hunt paths, tasks, services, or configs across endpoints.",
    },
    "tool": {
        "label": "Tools",
        "rank": 5,
        "pain": "Challenging",
        "priority": "P2 - High",
        "action": "Isolate impacted hosts and review execution telemetry.",
    },
    "ttp": {
        "label": "TTPs",
        "rank": 6,
        "pain": "Tough",
        "priority": "P1 - Critical",
        "action": "Author/tune Sigma or SIEM behavioral rules and sweep logs.",
    },
}

ATTACK_LOOKUP: dict[str, dict[str, str]] = {
    "T1059.001": {
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
    },
    "T1053.005": {
        "name": "Scheduled Task/Job: Scheduled Task",
        "tactic": "Persistence",
    },
    "T1547.001": {
        "name": "Boot or Logon Autostart Execution: Registry Run Keys",
        "tactic": "Persistence",
    },
    "T1566.001": {
        "name": "Phishing: Spearphishing Attachment",
        "tactic": "Initial Access",
    },
}

TYPE_ALIASES: dict[str, str] = {
    "hash": "hash",
    "sha256": "hash",
    "md5": "hash",
    "ip": "ip",
    "ipv4": "ip",
    "domain": "domain",
    "dns": "domain",
    "artifact": "artifact",
    "host_artifact": "artifact",
    "tool": "tool",
    "ttp": "ttp",
    "behavior": "ttp",
    "behaviour": "ttp",
}


def normalize_type(raw: str) -> str:
    key = raw.strip().lower().replace("-", "_").replace(" ", "_")
    return TYPE_ALIASES.get(key, "ttp")


def enrich(rows: list[dict[str, str]]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for idx, row in enumerate(rows, start=1):
        indicator = (row.get("indicator") or "").strip()
        if not indicator:
            continue

        tier_key = normalize_type(row.get("type") or "")
        tier = PYRAMID_TIERS[tier_key]

        mitre_id = (row.get("mitre_id") or "").strip().upper()
        ref = ATTACK_LOOKUP.get(mitre_id, {})

        technique_name = (
            (row.get("technique_name") or "").strip()
            or ref.get("name")
            or ("Unmapped" if not mitre_id else "Custom / External ID")
        )
        tactic = (row.get("tactic") or "").strip() or ref.get("tactic") or "Unspecified"
        notes = (row.get("notes") or "").strip() or "No notes."

        records.append(
            {
                "id": idx,
                "indicator": indicator,
                "tier": tier["label"],
                "rank": tier["rank"],
                "pain": tier["pain"],
                "priority": tier["priority"],
                "mitre_id": mitre_id or "N/A",
                "technique_name": technique_name,
                "tactic": tactic,
                "action": tier["action"],
                "notes": notes,
            }
        )

    records.sort(key=lambda r: (-r["rank"], r["id"]))
    return records


def load_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames is None:
            raise ValueError(f"Missing CSV header in {path}")
        return list(reader)


def write_markdown(records: list[dict[str, Any]], out_path: Path) -> None:
    lines = [
        "# MITRE & Pyramid of Pain Triage Report",
        "",
        "| Priority | Pyramid Tier | Pain | Indicator | MITRE ID | Tactic | Notes |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for r in records:
        ind = r["indicator"].replace("|", "\\|")
        notes = r["notes"].replace("|", "\\|")
        lines.append(
            f"| {r['priority']} | {r['tier']} | {r['pain']} | `{ind}` | `{r['mitre_id']}` | {r['tactic']} | {notes} |"
        )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Map IOCs to Pyramid of Pain & MITRE ATT&CK.")
    parser.add_argument("-i", "--input", type=Path, required=True, help="Input CSV path")
    parser.add_argument("-o", "--output-md", type=Path, default=Path("triage_report.md"))
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args()

    if not args.input.exists():
        print(f"Input not found: {args.input}", file=sys.stderr)
        return 1

    try:
        rows = load_csv(args.input)
    except (OSError, ValueError, csv.Error) as exc:
        print(f"CSV error: {exc}", file=sys.stderr)
        return 1

    records = enrich(rows)
    if not records:
        print("No valid rows found.", file=sys.stderr)
        return 1

    for r in records:
        print(f"[{r['priority']}] {r['tier']} -> {r['indicator']} ({r['mitre_id']} | {r['tactic']})")

    write_markdown(records, args.output_md)
    print(f"Saved Markdown report: {args.output_md}")

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
        print(f"Saved JSON export: {args.json_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
