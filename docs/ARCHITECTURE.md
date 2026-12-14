# Architecture

## Current processing path

```text
JSONL file -> CLI line reader -> format adapter and validation -> source-window detector -> JSON findings
```

The package is under `src/aegis/`:

- `events.py` maps normalized, Wazuh, and Suricata records to a small common event shape. Adapters preserve the input object in `raw_event` and record sensor provenance.
- `detector.py` validates thresholds and authorization ranges, forms time-window cohorts by source, calculates explainable heuristic signals, and emits findings.
- `cli.py` reads a JSONL file, handles malformed records, loads optional JSON configuration, and writes findings to stdout or a file.
- `demo.py` creates safe synthetic events. It does not perform network activity.

The core modules use only the Python standard library. The CLI owns file I/O; the detector accepts in-memory events and a config object, so it does not depend on a dashboard, database, or security product.

## Event grouping and signals

Events are sorted by timestamp and grouped by their `source` value. A sliding time window measures:

1. Count of events (burst).
2. Count of distinct action strings.
3. Count of distinct target strings.
4. Number and order of distinct stage strings observed.

Configured points from triggered signals are added and capped at 100. Severity is derived from the configured high-score cutoff. The score is neither calibrated confidence nor probability. The detector returns the strongest/latest cohort per source, not a sequence of separately managed incidents.

Authorization suppression currently checks the source IP against configured IP/CIDR ranges and optional start/end times. It cannot determine whether an individual activity was approved. Invalid policy ranges and malformed thresholds fail configuration validation.

## Data provenance

Each normalized event keeps the original record in `raw_event`, a sensor label, and any provided event identifiers. Findings include sensor names, source, time bounds, signal evidence, and event references. If an input event has no ID, the CLI uses its 1-based line number in the input file as an `event_ref`.

## Connector boundary

Wazuh and Suricata support means mapping exported JSON records from files. There is no API polling, socket listener, agent, credential handling, or ingestion queue. Future data sources should be implemented as adapters that produce the common event shape, then covered by fixture-based tests.

## Future direction (not implemented)

Potential later modules include real telemetry connectors, cross-source identity correlation, case management, ATT&CK mapping, statistical methods, and human-approved response. Introduce these only with a concrete use case and tests; no dashboard, API, AI service, database, or response subsystem is part of v0.3.0.
