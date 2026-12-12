# INUKA AEGIS

**Autonomous Threat Detection and Defensive Response Platform**

INUKA AEGIS is a local-first defensive prototype for correlating security telemetry, identifying suspicious bursts and sequences, and explaining why an alert was raised. Its first release is detection and investigation only: it does not scan, exploit, block, or otherwise change systems.

## What works in this prototype

- Reads normalized JSON Lines events, Wazuh JSON alerts, and Suricata EVE JSON.
- Groups activity into source-and-target sessions and scores event rate, action variation, target diversity, and stage progression.
- Suppresses alerts for configured authorized sources and maintenance windows.
- Produces evidence-backed JSON findings with contributing signals and an explicit heuristic (not probability) score.
- Includes synthetic benign and suspicious telemetry to demonstrate the pipeline.
- Uses only the Python standard library; no network access or paid AI service is required.

This is a prototype, not a production SIEM, endpoint agent, or real-world detector. It currently reads exported event files; it does not connect to live Wazuh/Suricata APIs or install sensors. Scores and thresholds need validation against a labelled dataset before operational use.

## Quick start

Requires Python 3.10 or newer. From this directory:

```bash
PYTHONPATH=src python -m aegis.demo --output data/demo_events.jsonl
PYTHONPATH=src python -m aegis.cli data/demo_events.jsonl --config config/aegis.json
```

In PowerShell, set `$env:PYTHONPATH = "src"` before those commands.

To analyze telemetry exported by Wazuh or Suricata:

```bash
PYTHONPATH=src python -m aegis.cli path/to/events.jsonl --format auto --config config/aegis.json --output findings.json
```

`--format auto` detects common Wazuh and Suricata shapes, or accepts normalized AEGIS events. Use `--format normalized`, `wazuh`, or `suricata` to select a format explicitly. Input is read only. Malformed lines are reported to stderr and skipped; use `--strict` to stop on the first malformed line.

To inspect the event schema and mapping limitations, see [docs/event-formats.md](docs/event-formats.md). See [docs/research-plan.md](docs/research-plan.md) for the experiment plan and limitations.

## Configuration

Edit `config/aegis.json`. Thresholds are intentionally visible and configurable. Authorized source IPs and CIDR ranges suppress alerts; use narrow entries and keep this file under change control. An authorization window can scope an allowlist entry with ISO 8601 `starts_at` and `ends_at` timestamps. Missing bounds mean unbounded. Times without a UTC offset are interpreted as UTC.

## Project layout

```text
src/aegis/          event normalization, detector, CLI, demo generator
config/             sample detector and authorization policy
data/               generated demonstration events
docs/               input schema and research plan
```

## Safety and privacy

- Run only on telemetry you are authorized to analyze.
- The prototype does not execute commands, contact hosts, or take containment actions.
- Logs may contain personal or sensitive data. Minimize, protect, and retain them according to your organization's policy.
- Do not treat an alert or score as proof of compromise. Review underlying events and authorization records.

## License

MIT. See [LICENSE](LICENSE).
