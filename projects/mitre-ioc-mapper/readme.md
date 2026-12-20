# MITRE & Pyramid of Pain IOC Mapper

A lightweight, offline Python CLI utility that maps observed indicators and events to **Pyramid of Pain** tiers and **MITRE ATT&CK** context, producing a prioritized terminal summary, a Markdown triage report, and an optional JSON export.

## Features
- Classifies indicator/event types (`hash`, `ip`, `domain`, `artifact`, `tool`, `ttp`) by Pyramid of Pain tier, attacker cost, and triage priority (`P1`–`P4`).
- Enriches entries with MITRE ATT&CK technique/sub-technique names and tactics using a built-in local lookup table (with optional CSV overrides).
- Sorts output by highest attacker pain / triage priority first.
- Exports a readable Markdown table (`triage_report.md`) and structured JSON (`triage_report.json`) with zero external dependencies (Python standard library only).

## Usage
```powershell
py -3 mitre-ioc-mapper.py -i sample-indicators.csv -o triage_report.md --json-out triage_report.json
