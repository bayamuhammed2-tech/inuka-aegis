"""Command-line entry point for local, read-only event analysis."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import sys

from . import __version__
from .detector import analyze, validate_config
from .events import adapt


class _JsonLogFormatter(logging.Formatter):
    """Emit compact structured diagnostics without copying raw event content."""

    def format(self, record: logging.LogRecord) -> str:
        item = {"level": record.levelname.lower(), "message": record.getMessage()}
        for key in ("line", "error"):
            if hasattr(record, key):
                item[key] = getattr(record, key)
        return json.dumps(item, ensure_ascii=False)


logger = logging.getLogger("aegis")


def load_config(path: str | None) -> dict:
    if not path:
        return {}
    with open(path, encoding="utf-8") as stream:
        config = json.load(stream)
    validate_config(config)
    return config


def main(argv: list[str] | None = None) -> int:
    logger.handlers.clear()
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_JsonLogFormatter())
    logger.addHandler(handler)
    logger.setLevel(logging.WARNING)
    logger.propagate = False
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
                    event = adapt(raw, args.format)
                    event["record_number"] = line_number
                    events.append(event)
                except (json.JSONDecodeError, ValueError, TypeError) as error:
                    if args.strict:
                        raise ValueError(f"line {line_number}: {error}") from error
                    logger.warning("skipping malformed event", extra={"line": line_number, "error": str(error)})
        result = {"product": "INUKA AEGIS", "version": __version__, "generated_at": datetime.now(timezone.utc).isoformat(), "input_events": len(events), "findings": analyze(events, config)}
        rendered = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
        if args.output:
            output_path = Path(args.output)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(rendered, encoding="utf-8")
            print(f"Analyzed {len(events)} event(s); wrote {len(result['findings'])} finding(s) to output file", file=sys.stderr)
        else:
            sys.stdout.write(rendered)
        return 0
    except (OSError, json.JSONDecodeError, ValueError) as error:
        logger.error("analysis failed", extra={"error": str(error)})
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
