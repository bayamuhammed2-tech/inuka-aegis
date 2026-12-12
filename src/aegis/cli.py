"""Command-line entry point for local, read-only event analysis."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

from .detector import analyze
from .events import adapt


def load_config(path: str | None) -> dict:
    if not path:
        return {}
    with open(path, encoding="utf-8") as stream:
        config = json.load(stream)
    if not isinstance(config, dict):
        raise ValueError("configuration must be a JSON object")
    return config


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Analyze exported security events with INUKA AEGIS (read only).")
    parser.add_argument("input", help="JSONL event file")
    parser.add_argument("--format", choices=("auto", "normalized", "wazuh", "suricata"), default="auto")
    parser.add_argument("--config", help="JSON configuration file")
    parser.add_argument("--output", help="write findings JSON to this file (default: stdout)")
    parser.add_argument("--strict", action="store_true", help="stop at first malformed event")
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
        events = []
        with open(args.input, encoding="utf-8") as stream:
            for line_number, line in enumerate(stream, 1):
                if not line.strip():
                    continue
                try:
                    raw = json.loads(line)
                    if not isinstance(raw, dict):
                        raise ValueError("event must be a JSON object")
                    events.append(adapt(raw, args.format))
                except (json.JSONDecodeError, ValueError, TypeError) as error:
                    message = f"{args.input}:{line_number}: {error}"
                    if args.strict:
                        raise ValueError(message) from error
                    print(message, file=sys.stderr)
        result = {"product": "INUKA AEGIS", "version": "0.2.0", "generated_at": datetime.now(timezone.utc).isoformat(), "input_events": len(events), "findings": analyze(events, config)}
        rendered = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
            print(f"Analyzed {len(events)} event(s); wrote {len(result['findings'])} finding(s) to {args.output}", file=sys.stderr)
        else:
            sys.stdout.write(rendered)
        return 0
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"aegis: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
