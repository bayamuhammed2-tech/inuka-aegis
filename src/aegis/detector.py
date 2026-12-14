"""Explainable heuristic detector for suspicious event sequences."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import ipaddress
from typing import Any


def _time(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _matches(source: str, entry: dict[str, Any], now: datetime) -> bool:
    try:
        address = ipaddress.ip_address(source)
        network = ipaddress.ip_network(entry["source"], strict=False)
        if address not in network:
            return False
    except (ValueError, KeyError):
        return False
    for bound, predicate in (("starts_at", lambda t: now >= t), ("ends_at", lambda t: now <= t)):
        if entry.get(bound):
            try:
                if not predicate(_time(entry[bound])):
                    return False
            except ValueError:
                return False
    return True


def is_authorized(source: str, policy: dict[str, Any], when: datetime) -> bool:
    return any(_matches(source, item, when) for item in policy.get("authorized_sources", []))


def validate_config(config: dict[str, Any]) -> None:
    """Reject malformed policy and unsafe threshold values before analysis."""
    if not isinstance(config, dict):
        raise ValueError("configuration must be a JSON object")
    thresholds = config.get("thresholds", {})
    if not isinstance(thresholds, dict):
        raise ValueError("thresholds must be a JSON object")
    positive = {"window_seconds", "minimum_events", "burst_events", "action_variations", "target_diversity", "stage_progression", "high_score"}
    nonnegative = {"burst_points", "variation_points", "diversity_points", "progression_points"}
    for key in positive | nonnegative:
        if key not in thresholds:
            continue
        value = thresholds[key]
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"threshold {key} must be an integer")
        if (key in positive and value <= 0) or (key in nonnegative and value < 0):
            qualifier = "positive" if key in positive else "nonnegative"
            raise ValueError(f"threshold {key} must be {qualifier}")
    entries = config.get("authorized_sources", [])
    if not isinstance(entries, list):
        raise ValueError("authorized_sources must be a JSON array")
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or not isinstance(entry.get("source"), str):
            raise ValueError(f"authorized_sources[{index}] needs a source CIDR string")
        try:
            ipaddress.ip_network(entry["source"], strict=False)
        except ValueError as error:
            raise ValueError(f"authorized_sources[{index}].source is not a valid IP or CIDR") from error
        for bound in ("starts_at", "ends_at"):
            if entry.get(bound):
                try:
                    _time(entry[bound])
                except (TypeError, ValueError) as error:
                    raise ValueError(f"authorized_sources[{index}].{bound} must be ISO 8601") from error
        if entry.get("starts_at") and entry.get("ends_at"):
            if _time(entry["starts_at"]) > _time(entry["ends_at"]):
                raise ValueError(f"authorized_sources[{index}] starts_at must not be later than ends_at")


def analyze(events: list[dict[str, Any]], config: dict[str, Any]) -> list[dict[str, Any]]:
    """Create findings for source/target sessions; scores are heuristic points."""
    validate_config(config)
    thresholds = config.get("thresholds", {})
    window = timedelta(seconds=int(thresholds.get("window_seconds", 60)))
    minimum = int(thresholds.get("minimum_events", 5))
    # Group by source so target diversity can be measured within its time window.
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        groups[event["source"]].append(event)

    findings: list[dict[str, Any]] = []
    for source, items in sorted(groups.items()):
        items.sort(key=lambda item: _time(item["timestamp"]))
        left = 0
        for right, current in enumerate(items):
            now = _time(current["timestamp"])
            while left < right and now - _time(items[left]["timestamp"]) > window:
                left += 1
            cohort = items[left:right + 1]
            if len(cohort) < minimum or is_authorized(source, config, now):
                continue
            actions = {event["action"] for event in cohort}
            targets = sorted({event["target"] for event in cohort})
            stages = [event["stage"] for event in cohort]
            signals = []
            score = 0
            if len(cohort) >= int(thresholds.get("burst_events", 10)):
                points = int(thresholds.get("burst_points", 30)); score += points
                signals.append({"name": "event_burst", "points": points, "evidence": f"{len(cohort)} events within {int(window.total_seconds())} seconds"})
            if len(actions) >= int(thresholds.get("action_variations", 4)):
                points = int(thresholds.get("variation_points", 25)); score += points
                signals.append({"name": "action_variation", "points": points, "evidence": f"{len(actions)} distinct actions"})
            if len(targets) >= int(thresholds.get("target_diversity", 3)):
                points = int(thresholds.get("diversity_points", 20)); score += points
                signals.append({"name": "target_diversity", "points": points, "evidence": f"{len(targets)} distinct targets"})
            progression = len(dict.fromkeys(stages))
            if progression >= int(thresholds.get("stage_progression", 3)):
                points = int(thresholds.get("progression_points", 25)); score += points
                signals.append({"name": "stage_progression", "points": points, "evidence": "Observed stages: " + " -> ".join(dict.fromkeys(stages))})
            if not signals:
                continue
            findings.append({
                "finding_id": f"aegis-{source}-{now.strftime('%Y%m%dT%H%M%SZ')}",
                "source": source, "target": targets[0], "targets": targets,
                "first_seen": cohort[0]["timestamp"], "last_seen": current["timestamp"],
                "event_count": len(cohort), "score": min(score, 100),
                "score_type": "heuristic_points_not_probability",
                "severity": "high" if score >= int(thresholds.get("high_score", 70)) else "medium",
                "signals": signals,
                "event_ids": [e["event_id"] for e in cohort if e.get("event_id")],
                "event_refs": [e.get("event_id") or f"record:{e.get('record_number', '?')}" for e in cohort],
                "sensors": sorted({e["sensor"] for e in cohort}),
                "recommendation": "Review the source, raw event evidence, and authorization records. No containment was performed.",
            })
    # Keep the strongest/latest explanation for each source.
    best: dict[str, dict[str, Any]] = {}
    for item in findings:
        key = item["source"]
        if key not in best or (item["score"], item["last_seen"]) > (best[key]["score"], best[key]["last_seen"]):
            best[key] = item
    return sorted(best.values(), key=lambda item: (-item["score"], item["source"]))
