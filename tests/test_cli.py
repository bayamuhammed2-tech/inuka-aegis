"""Command-line smoke tests using temporary JSONL files."""

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from aegis.cli import main
from aegis.demo import generate


class CliTests(unittest.TestCase):
    def test_demo_jsonl_to_findings_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_file = root / "events.jsonl"
            output_file = root / "nested" / "findings.json"
            input_file.write_text("".join(json.dumps(event) + "\n" for event in generate()), encoding="utf-8")
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                result = main([str(input_file), "--output", str(output_file)])
            self.assertEqual(result, 0)
            findings = json.loads(output_file.read_text(encoding="utf-8"))["findings"]
            self.assertEqual(len(findings), 1)
            self.assertEqual(len(findings[0]["event_refs"]), 12)

    def test_malformed_line_is_skipped_or_fails_in_strict_mode(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            input_file = Path(directory) / "bad.jsonl"
            input_file.write_text("not json\n", encoding="utf-8")
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                self.assertEqual(main([str(input_file)]), 0)
            self.assertIn('"line": 1', stderr.getvalue())
            self.assertEqual(json.loads(stdout.getvalue())["input_events"], 0)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main([str(input_file), "--strict"]), 2)

    def test_findings_reference_line_number_when_event_has_no_id(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            input_file = Path(directory) / "events.jsonl"
            records = []
            for index, event in enumerate(generate()[:5]):
                event = dict(event, timestamp=f"2026-01-01T00:00:0{index}+00:00")
                event.pop("event_id")
                records.append(json.dumps(event))
            input_file.write_text("\n".join(records) + "\n", encoding="utf-8")
            output = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main([str(input_file)]), 0)
            finding = json.loads(output.getvalue())["findings"][0]
            self.assertEqual(finding["event_refs"], [f"record:{number}" for number in range(1, 6)])


if __name__ == "__main__":
    unittest.main()
