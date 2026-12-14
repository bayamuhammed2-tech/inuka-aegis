"""Read-only adapters that map common telemetry shapes to AEGIS events."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable


def _first(*values: Any, default: Any = "unknown") -> Any:
    return next((value for value in values if value not in (None, "")), default)


def _iso(value: Any) -> str:
    if value is None or value == "" or isinstance(value, bool):
        raise ValueError("timestamp is required")
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError) as error:
            raise ValueError("timestamp is outside the supported range") from error
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as error:
        raise ValueError("invalid ISO 8601 timestamp") from error
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def normalized(record: dict[str, Any]) -> dict[str, Any]:
    """Validate detector-required keys while retaining optional fields and raw data."""
    if not isinstance(record, dict):
        raise ValueError("event must be a JSON object")
    required = ("timestamp", "source", "target", "action", "stage")
    missing = [key for key in required if record.get(key) in (None, "")]
    if missing:
        raise ValueError("missing required field(s): " + ", ".join(missing))
    result = {key: str(record[key]).strip() for key in required}
    for key in required[1:]:
        value = record[key]
        if isinstance(value, bool) or not isinstance(value, (str, int, float)):
            raise ValueError(f"{key} must be a string or number")
    empty = [key for key in required if not result[key]]
    if empty:
        raise ValueError("empty required field(s): " + ", ".join(empty))
    result["timestamp"] = _iso(record["timestamp"])
    if record.get("service") is not None:
        result["service"] = str(record["service"])
    result["event_id"] = str(record.get("event_id", ""))
    result["sensor"] = str(record.get("sensor", "unknown"))
    metadata = record.get("metadata", {})
    if not isinstance(metadata, dict):
        raise ValueError("metadata must be a JSON object")
    result["metadata"] = metadata
    result["raw_event"] = record.get("raw_event", record)
    for optional in (
        "event_type", "source_ip", "destination_ip", "source_host",
        "destination_host", "user", "severity", "origin",
    ):
        if record.get(optional) is not None:
            result[optional] = record[optional]
    return result


def from_wazuh(record: dict[str, Any]) -> dict[str, Any]:
    """Map a Wazuh JSON alert; this adapter does not fetch from a Wazuh API."""
    if not isinstance(record, dict):
        raise ValueError("Wazuh event must be a JSON object")
    data = record.get("data") or {}
    agent = record.get("agent") or {}
    rule = record.get("rule") or {}
    if not all(isinstance(item, dict) for item in (data, agent, rule)):
        raise ValueError("Wazuh data, agent, and rule fields must be JSON objects")
    source_ip = data.get("srcip") or data.get("src_ip") or record.get("srcip")
    destination_ip = data.get("dstip") or data.get("dst_ip") or record.get("dstip")
    host = agent.get("name") or agent.get("id")
    src = source_ip or data.get("src_host") or record.get("source")
    dst = destination_ip or data.get("dst_host") or record.get("target") or host
    if not src or not dst:
        raise ValueError("Wazuh event needs source identity and destination identity (IP or host)")
    description = rule.get("description") or "wazuh_alert"
    groups = rule.get("groups") or []
    if not isinstance(groups, list) or not all(isinstance(group, str) for group in groups):
        raise ValueError("Wazuh rule.groups must be a list of strings")
    recognized = {"reconnaissance", "discovery", "initial_access", "execution", "persistence", "lateral_movement", "exfiltration"}
    stage = next((group.lower() for group in groups if group.lower() in recognized), "alert")
    return normalized({
        "timestamp": _first(record.get("timestamp"), record.get("@timestamp"), default=None),
        "source": src,
        "target": dst,
        "service": _first(data.get("protocol"), data.get("dstport"), default=None),
        "action": str(description),
        "stage": stage,
        "event_id": record.get("id", ""),
        "sensor": "wazuh",
        "metadata": {"rule_id": rule.get("id"), "level": rule.get("level"), "groups": groups},
        "raw_event": record,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_host": host,
        "destination_host": host if not destination_ip else None,
        "origin": "wazuh",
    })


def from_suricata(record: dict[str, Any]) -> dict[str, Any]:
    """Map a Suricata EVE JSON record, including alert and flow events."""
    if not isinstance(record, dict):
        raise ValueError("Suricata event must be a JSON object")
    alert = record.get("alert") or {}
    if not isinstance(alert, dict):
        raise ValueError("Suricata alert field must be a JSON object")
    if not record.get("event_type"):
        raise ValueError("Suricata event_type is required")
    event_type = str(record["event_type"])
    if not record.get("src_ip") or not record.get("dest_ip"):
        raise ValueError("Suricata event needs src_ip and dest_ip to be analyzed")
    signature = alert.get("signature") or event_type
    return normalized({
        "timestamp": record.get("timestamp"),
        "source": record.get("src_ip", "unknown"),
        "target": record.get("dest_ip", "unknown"),
        "service": _first(record.get("app_proto"), record.get("proto"), record.get("dest_port"), default=None),
        "action": signature,
        "stage": "alert" if event_type == "alert" else event_type,
        "event_id": record.get("flow_id", ""),
        "sensor": "suricata",
        "metadata": {"event_type": event_type, "category": alert.get("category"), "signature_id": alert.get("signature_id"), "severity": alert.get("severity")},
        "raw_event": record,
        "event_type": event_type,
        "source_ip": record.get("src_ip"),
        "destination_ip": record.get("dest_ip"),
        "severity": alert.get("severity"),
        "origin": "suricata",
    })


def adapt(record: dict[str, Any], event_format: str = "auto") -> dict[str, Any]:
    if event_format == "normalized":
        return normalized(record)
    if event_format == "wazuh":
        return from_wazuh(record)
    if event_format == "suricata":
        return from_suricata(record)
    if event_format != "auto":
        raise ValueError(f"unsupported format: {event_format}")
    if "timestamp" in record and "event_type" in record and ("src_ip" in record or "dest_ip" in record):
        return from_suricata(record)
    if "rule" in record and ("agent" in record or "data" in record):
        return from_wazuh(record)
    return normalized(record)


def adapt_many(records: Iterable[dict[str, Any]], event_format: str = "auto") -> list[dict[str, Any]]:
    return [adapt(record, event_format) for record in records]
