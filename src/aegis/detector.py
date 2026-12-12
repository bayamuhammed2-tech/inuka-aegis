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


def analyze(events: list[dict[str, Any]], config: dict[str, Any]) -> list[dict[str, Any]]:
    """Create findings for source/target sessions; scores are heuristic points."""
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
