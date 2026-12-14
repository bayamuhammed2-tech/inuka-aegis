"""Tests for input validation and source adapters."""

import unittest

from aegis.events import adapt, normalized


class EventAdapterTests(unittest.TestCase):
    def test_normalized_event_canonicalizes_time_and_preserves_raw(self) -> None:
        record = {
            "timestamp": "2026-01-01T03:00:00+03:00", "source": "198.51.100.4",
            "target": "10.0.0.2", "service": "https", "action": "request",
            "stage": "discovery", "custom": "preserved",
        }
        event = normalized(record)
        self.assertEqual(event["timestamp"], "2026-01-01T00:00:00+00:00")
        self.assertEqual(event["raw_event"]["custom"], "preserved")

    def test_missing_and_invalid_timestamp_are_rejected(self) -> None:
        event = {"source": "s", "target": "t", "service": "web", "action": "a", "stage": "x"}
        with self.assertRaisesRegex(ValueError, "missing required field.*timestamp"):
            normalized(event)
        event["timestamp"] = "not-a-date"
        with self.assertRaisesRegex(ValueError, "invalid ISO 8601"):
            normalized(event)

    def test_wazuh_adapter_maps_agent_identity_without_inventing_ip(self) -> None:
        record = {
            "timestamp": "2026-01-01T00:00:00Z", "agent": {"name": "lab-sensor"},
            "rule": {"id": "5710", "description": "SSH authentication failure", "groups": ["authentication", "discovery"]},
            "data": {"srcip": "198.51.100.9"},
        }
        event = adapt(record)
        self.assertEqual(event["source"], "198.51.100.9")
        self.assertEqual(event["target"], "lab-sensor")
        self.assertEqual(event["stage"], "discovery")
        self.assertEqual(event["raw_event"], record)
        self.assertNotIn("destination_ip", event)
        self.assertNotIn("service", event)

    def test_suricata_adapter_keeps_provenance_and_severity(self) -> None:
        record = {
            "timestamp": "2026-01-01T00:00:00Z", "event_type": "alert",
            "src_ip": "198.51.100.9", "dest_ip": "10.0.0.5", "dest_port": 443,
            "alert": {"signature": "Example signature", "severity": 2},
        }
        event = adapt(record)
        self.assertEqual(event["sensor"], "suricata")
        self.assertEqual(event["severity"], 2)
        self.assertEqual(event["action"], "Example signature")
        self.assertEqual(event["raw_event"], record)

    def test_incomplete_suricata_event_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "missing required field.*timestamp"):
            adapt({"event_type": "alert", "src_ip": "198.51.100.3", "dest_ip": "10.0.0.3"})
        with self.assertRaisesRegex(ValueError, "needs src_ip and dest_ip"):
            adapt({"timestamp": "2026-01-01T00:00:00Z", "event_type": "alert", "src_ip": "198.51.100.3"})


if __name__ == "__main__":
    unittest.main()
