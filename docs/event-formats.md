# Event formats

AEGIS stores one normalized record per input line. Required detector keys are `timestamp`, `source`, `target`, `action`, and `stage`; `service` is optional:

```json
{"timestamp":"2026-01-01T00:00:00Z","source":"198.51.100.7","target":"10.0.0.20","service":"https","action":"request_name","stage":"reconnaissance","event_id":"optional","sensor":"optional","metadata":{}}
```

`timestamp` accepts ISO 8601 with an offset or `Z`; numeric Unix timestamps are accepted. Naive timestamps are interpreted as UTC. Missing or invalid timestamps are rejected, never replaced with the current time. `event_id`, `sensor`, object `metadata`, service, endpoint details, and `origin` are optional. Adapters preserve the original JSON record in `raw_event`.

## Wazuh

Use exported JSON alert records with `rule` and usually `agent` or `data`. The adapter maps `data.srcip`/`data.src_ip` (or a source host label) to source, destination IP/host (or the agent identity) to target, the rule description to action, and a recognized rule group to stage. Other records use the derived category `alert`. Wazuh fields vary by decoder; records without timestamp or usable source/target identity are rejected. Review the normalized output on representative exports before relying on it.

## Suricata EVE

Use one EVE JSON record per line. The adapter maps `src_ip`, `dest_ip`, optional `app_proto`/`proto`/`dest_port`, timestamp, and alert signature/event type. It requires timestamp, event type, and both endpoint IPs for this detector. It does not inspect PCAPs, connect to Suricata, or infer MITRE ATT&CK stages.

## Limitations

Source-target grouping is deliberately simple. NAT, proxies, shared scanners, missing IP fields, and incomplete logs can skew results. Authorization suppression currently uses source IP/CIDR only; it cannot prove that a particular activity was approved. Preserve raw records separately so analysts can validate mappings and evidence.
