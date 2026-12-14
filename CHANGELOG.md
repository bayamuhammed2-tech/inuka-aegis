# Changelog

Changes of user-facing interest are recorded here. Versions follow semantic versioning once stable releases begin; the project is currently alpha.

## Unreleased (targeting 0.3.0)

- Added installable Python package metadata and `aegis` / `aegis-demo` entry points.
- Added standard-library automated tests and Windows/Ubuntu CI workflow.
- Reject missing or invalid timestamps instead of substituting the current time.
- Preserve raw source events and include event IDs or input line references in findings.
- Validate detector thresholds and authorized IP/CIDR policy at load time.
- Added open-source contribution, security, community, and issue/PR guidance.
- Clarified the implemented scope and future architecture in the documentation.

## 0.2.0 - 2026-12-12

- Initial published prototype with JSONL analysis, Wazuh/Suricata file adapters, heuristic scoring, synthetic events, and MIT license.
