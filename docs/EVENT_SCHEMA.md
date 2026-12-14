# AEGIS event schema

Input is newline-delimited JSON: one JSON object per record. Each record must contain these fields to participate in detection:

| Field | Type | Meaning |
| --- | --- | --- |
| `timestamp` | ISO 8601 string or Unix timestamp | When the source recorded the event; a naive ISO timestamp is treated as UTC. |
| `source` | string | Source address, host, or stable source label used for correlation. |
| `target` | string | Destination address, host, or target label. |
| `action` | string | Event or rule description used for variation counting. |
| `stage` | string | Source-provided event category used for stage progression. |

Optional fields include `service` (protocol, service, or port when present), `event_id`, `sensor`, `metadata`, `event_type`, `source_ip`, `destination_ip`, `source_host`, `destination_host`, `user`, `severity`, and `origin`. The original record is preserved in `raw_event`. Missing optional source fields remain absent; required detector fields are never populated with a made-up current timestamp or fake IP.

Example normalized event:

```json
{"timestamp":"2026-01-01T00:00:00Z","source":"198.51.100.7","target":"10.0.0.20","service":"https","action":"request_name","stage":"discovery","event_id":"example-1","sensor":"example","metadata":{}}
```

## Source adapters

`--format auto` recognizes common Suricata EVE records by `event_type` and IP keys, and Wazuh alerts with `rule` plus `agent` or `data`. The adapters map only fields described in [event-formats.md](event-formats.md). Export schemas vary; inspect representative normalized output and validate the mapping for your environment before using results.

The Wazuh adapter uses the agent identity as an endpoint label when an IP is absent, but it does not invent an IP. A record without adequate source/target identity or timestamp is skipped (or fails under `--strict`). The Suricata adapter requires timestamp and source/target values for this detector.

## Findings and evidence

Findings include the heuristic score, severity, signal names and evidence, sensors, and `event_refs`. When the source record has no ID, the CLI uses `record:N`, where N is the input file's 1-based line number. Keep the exact input file if you need to resolve such references later.

Scores are configurable points and severity is a threshold label. Neither is a probability, calibrated confidence, or evidence that an attack succeeded.
