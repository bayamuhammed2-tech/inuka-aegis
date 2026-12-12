"""Read-only adapters that map common telemetry shapes to AEGIS events."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable


def _first(*values: Any, default: Any = "unknown") -> Any:
    return next((value for value in values if value not in (None, "")), default)


def _iso(value: Any) -> str:
    if value is None or value == "":
        return datetime.now(timezone.utc).isoformat()
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc).isoformat()
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return datetime.now(timezone.utc).isoformat()
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def normalized(record: dict[str, Any]) -> dict[str, Any]:
    """Validate the required event keys and canonicalize timestamp and strings."""
    required = ("timestamp", "source", "target", "service", "action", "stage")
    missing = [key for key in required if record.get(key) in (None, "")]
    if missing:
        raise ValueError("missing required field(s): " + ", ".join(missing))
    result = {key: str(record[key]) for key in required}
    result["timestamp"] = _iso(record["timestamp"])
    result["event_id"] = str(record.get("event_id", ""))
    result["sensor"] = str(record.get("sensor", "unknown"))
    result["authorized"] = bool(record.get("authorized", False))
    result["metadata"] = record.get("metadata", {}) if isinstance(record.get("metadata", {}), dict) else {}
    return result


def from_wazuh(record: dict[str, Any]) -> dict[str, Any]:
    """Map a Wazuh JSON alert; this adapter does not fetch from a Wazuh API."""
    data = record.get("data") or {}
    src = data.get("srcip") or data.get("src_ip") or record.get("srcip") or "unknown"
    dst = data.get("dstip") or data.get("dst_ip") or record.get("dstip") or record.get("agent", {}).get("name", "unknown")
    rule = record.get("rule") or {}
    description = rule.get("description", "wazuh_alert")
    groups = rule.get("groups") or []
    stage = next((g for g in groups if g.lower() in {"reconnaissance", "discovery", "initial_access", "execution", "persistence", "lateral_movement", "exfiltration"}), "alert")
    return normalized({
        "timestamp": _first(record.get("timestamp"), record.get("@timestamp")),
        "source": src,
        "target": dst,
        "service": _first(data.get("protocol"), data.get("dstport"), default="host"),
        "action": description,
        "stage": stage,
        "event_id": record.get("id", ""),
        "sensor": "wazuh",
        "metadata": {"rule_id": rule.get("id"), "level": rule.get("level"), "groups": groups},
    })


def from_suricata(record: dict[str, Any]) -> dict[str, Any]:
    """Map a Suricata EVE JSON record, including alert and flow events."""
    alert = record.get("alert") or {}
    event_type = str(record.get("event_type", "event"))
    signature = alert.get("signature") or event_type
    return normalized({
        "timestamp": record.get("timestamp"),
        "source": record.get("src_ip", "unknown"),
        "target": record.get("dest_ip", "unknown"),
        "service": _first(record.get("app_proto"), record.get("proto"), record.get("dest_port"), default="network"),
        "action": signature,
        "stage": "alert" if event_type == "alert" else event_type,
        "event_id": record.get("flow_id", ""),
        "sensor": "suricata",
        "metadata": {"event_type": event_type, "category": alert.get("category"), "signature_id": alert.get("signature_id"), "severity": alert.get("severity")},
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
