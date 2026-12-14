"""Tests for explainable behavioral scoring and authorization policy."""

import unittest
from datetime import datetime, timezone

from aegis.detector import analyze, is_authorized, validate_config
from aegis.demo import generate


class DetectorTests(unittest.TestCase):
    def test_demo_produces_reproducible_explainable_finding(self) -> None:
        config = {"thresholds": {"minimum_events": 5, "burst_events": 10}}
        first = analyze(generate(), config)
        second = analyze(generate(), config)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0]["score_type"], "heuristic_points_not_probability")
        self.assertEqual(first[0]["event_count"], 12)
        self.assertTrue(first[0]["event_refs"])
        self.assertIn("event_burst", {signal["name"] for signal in first[0]["signals"]})

    def test_target_diversity_is_measured_across_one_source(self) -> None:
        events = []
        for index in range(5):
            events.append({
                "timestamp": f"2026-01-01T00:00:0{index}+00:00", "source": "198.51.100.5",
                "target": f"10.0.0.{index+1}", "service": "https", "action": f"action-{index}",
                "stage": "discovery", "sensor": "test", "event_id": f"e-{index}",
            })
        config = {"thresholds": {"minimum_events": 5, "target_diversity": 3}}
        finding = analyze(events, config)[0]
        self.assertEqual(len(finding["targets"]), 5)
        self.assertIn("target_diversity", {signal["name"] for signal in finding["signals"]})

    def test_authorized_source_is_suppressed_only_in_window(self) -> None:
        policy = {"authorized_sources": [{
            "source": "10.0.0.5/32", "starts_at": "2026-01-01T00:00:00Z", "ends_at": "2026-01-02T00:00:00Z",
        }]}
        active = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
        expired = datetime(2026, 1, 3, tzinfo=timezone.utc)
        self.assertTrue(is_authorized("10.0.0.5", policy, active))
        self.assertFalse(is_authorized("10.0.0.5", policy, expired))
        self.assertFalse(is_authorized("10.0.0.6", policy, active))
        authorized_events = [dict(event, source="10.0.0.5") for event in generate()]
        self.assertEqual(analyze(authorized_events, policy), [])

    def test_invalid_policy_and_thresholds_are_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "not a valid IP"):
            validate_config({"authorized_sources": [{"source": "not-an-ip"}]})
        with self.assertRaisesRegex(ValueError, "must be positive"):
            validate_config({"thresholds": {"window_seconds": 0}})
        with self.assertRaisesRegex(ValueError, "starts_at must not be later"):
            validate_config({"authorized_sources": [{
                "source": "10.0.0.1", "starts_at": "2026-02-01T00:00:00Z", "ends_at": "2026-01-01T00:00:00Z",
            }]})


if __name__ == "__main__":
    unittest.main()
