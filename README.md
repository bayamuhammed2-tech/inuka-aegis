# INUKA AEGIS

**Local-first, explainable analysis of defensive security events.**

An Open Kenya AI project.

INUKA AEGIS is an open source Python prototype for reading exported security events, correlating activity over short time windows, and returning evidence-backed findings. It runs locally without an account, external service, AI API, or runtime package dependency.

> This is an early research prototype. It analyzes files you provide. It does not install sensors, monitor a host, contact addresses in event data, scan, exploit, block, or contain anything. Scores are heuristic points, not attack probabilities.

## Try the included sample

Requirements: Python 3.10 or newer and `pip`. No `.env` file or credentials are needed.

The current code was locally checked on Windows with Python 3.12.10. Linux instructions and an Ubuntu CI job are provided, but Linux has not yet been verified in this workspace; check the repository's Actions results before treating that platform as confirmed.

### Windows PowerShell

```powershell
git clone https://github.com/bayamuhammed2-tech/inuka-aegis.git
cd inuka-aegis
py -3 -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -e .
& .\.venv\Scripts\python.exe -m aegis.cli data/demo_events.jsonl --config config/aegis.json --output work/findings.json
Get-Content work/findings.json
```

### Linux

```bash
git clone https://github.com/bayamuhammed2-tech/inuka-aegis.git
cd inuka-aegis
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/python -m aegis.cli data/demo_events.jsonl --config config/aegis.json --output work/findings.json
cat work/findings.json
```

The sample contains 15 invented events using documentation/private-network IP addresses. The expected result is one finding for the synthetic source, with event references and contributing signal evidence. The output score is an illustrative heuristic, not a probability or proof of compromise.

To generate a fresh copy of the synthetic input, run `python -m aegis.demo --output work/demo_events.jsonl` using the virtual environment's Python executable, then pass that file to `aegis.cli`.

## Analyze an exported JSONL file

After installation, the `aegis` command is available in the environment. Each input line must be a JSON object. Supported formats are normalized AEGIS records, exported Wazuh alerts, and Suricata EVE JSON:

```text
aegis events.jsonl --format auto --config config/aegis.json --output work/findings.json
```

`--format auto` recognizes common Wazuh and Suricata record shapes and otherwise validates the normalized shape. Choose `normalized`, `wazuh`, or `suricata` explicitly when the source is known. Malformed lines are skipped with structured diagnostics; add `--strict` to stop at the first malformed line. Input files are opened read only. Output directories are created when needed.

See [Event schema](docs/EVENT_SCHEMA.md) for required fields and adapter limitations, and [Architecture](docs/ARCHITECTURE.md) for what the current engine does.

## What is implemented

- JSONL file ingestion and validation.
- Adapters for common exported Wazuh alert and Suricata EVE JSON shapes. These are file adapters, not live integrations.
- Deterministic short-window behavioral signals: event bursts, distinct action count, target diversity, and observed stage progression.
- Source IP/CIDR authorization suppression with optional ISO 8601 time bounds.
- JSON findings with heuristic points, severity, signal explanations, sensors, and event references.
- Synthetic example events and a local CLI.

Not implemented: host monitoring, live sensor/API connectors, a dashboard or API, incident case management, MITRE ATT&CK mapping, statistical anomaly detection, AI analysis, or automated response.

## Configuration

Copy and edit `config/aegis.json` to adjust thresholds and authorized source ranges. Allowlist rules suppress alerts for the specified source while their time window is active; they do not establish that every action from that source was approved. Keep entries narrow and review them. The checked-in entry is an example lab address only.

There are no configuration environment variables, so no `.env` file is needed. `.env` files are ignored if you add local settings later.

## Development

```text
python -m unittest discover -s tests -v
```

To install into an isolated environment and run the same sample workflow, follow the platform steps above. See [Development guide](docs/DEVELOPMENT.md) and [CONTRIBUTING.md](CONTRIBUTING.md) before sending changes. GitHub Actions is configured to run the test suite on Windows and Ubuntu for Python 3.10 and 3.12; check the Actions tab for CI results after changes are pushed.

## Safety and privacy

- Analyze only telemetry you are authorized to use.
- Real logs can contain identifiers or sensitive details. Keep them outside the repository, minimize access, and follow your retention rules.
- Findings are leads for human review. Check the underlying records and authorization context.
- AEGIS does not execute event content or take response actions.
- Report security issues privately as described in [SECURITY.md](SECURITY.md); do not put sensitive logs or exploit details in a public issue.

## License

MIT. The existing license is preserved in [LICENSE](LICENSE).

## Project status

Version 0.3.0 is an alpha developer prototype. It is suitable for local experimentation and contributions, not production security decisions. See [CHANGELOG.md](CHANGELOG.md) and the [research plan](docs/research-plan.md) for scope and next steps.
