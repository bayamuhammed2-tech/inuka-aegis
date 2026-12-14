"""Generate a small deterministic synthetic event file for a safe local demo."""

import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path


def generate() -> list[dict]:
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    events = []
    for i in range(12):
        events.append({"timestamp": (start + timedelta(seconds=i * 3)).isoformat(), "source": "198.51.100.77", "target": "10.0.0.20", "service": "https", "action": f"probe_{i % 5}", "stage": ["reconnaissance", "discovery", "initial_access"][min(i // 4, 2)], "event_id": f"demo-{i+1}", "sensor": "synthetic"})
    for i in range(3):
        events.append({"timestamp": (start + timedelta(minutes=5, seconds=i * 30)).isoformat(), "source": "10.0.0.5", "target": "10.0.0.20", "service": "https", "action": "health_check", "stage": "maintenance", "event_id": f"health-{i+1}", "sensor": "synthetic"})
    return events


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default="data/demo_events.jsonl")
    args = parser.parse_args()
    path = Path(args.output)
    path.parent.mkdir(parents=True, exist_ok=True)
    events = generate()
    path.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
    print(f"Wrote {len(events)} synthetic events to {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
