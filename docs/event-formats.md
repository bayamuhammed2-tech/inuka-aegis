# Event formats

AEGIS stores one normalized record per input line. Required keys:

```json
{"timestamp":"2026-01-01T00:00:00Z","source":"198.51.100.7","target":"10.0.0.20","service":"https","action":"request_name","stage":"reconnaissance","event_id":"optional","sensor":"optional","metadata":{}}
```

`timestamp` accepts ISO 8601 with an offset or `Z`; numeric Unix timestamps are accepted by adapters. Naive timestamps are interpreted as UTC. Required values become strings. `event_id`, `sensor`, and object `metadata` are optional.

## Wazuh

Use exported JSON alert records with `rule` and usually `agent` or `data`. The adapter maps `data.srcip`/`data.src_ip` to source, destination IP (or agent name) to target, the rule description to action, and a recognized rule group to stage. Other records use stage `alert`. Wazuh fields vary by decoder; review the normalized output on representative exports before relying on it.

## Suricata EVE

Use one EVE JSON record per line. The adapter maps `src_ip`, `dest_ip`, `app_proto`/`proto`/`dest_port`, timestamp, and alert signature/event type. It does not inspect PCAPs, connect to Suricata, or infer MITRE ATT&CK stages.

## Limitations

Source-target grouping is deliberately simple. NAT, proxies, shared scanners, missing IP fields, and incomplete logs can skew results. Authorization suppression currently uses source IP/CIDR only; it cannot prove that a particular activity was approved. Preserve raw records separately so analysts can validate mappings and evidence.
