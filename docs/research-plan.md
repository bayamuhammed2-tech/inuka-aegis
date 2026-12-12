# Research plan

## Question

Does cross-event temporal correlation plus an explicit authorization policy improve detection of controlled, simulated automated activity at an acceptable false-alert rate compared with individual-event rules?

## Current state

The v0.2 implementation is a deterministic heuristic over exported events. It provides a runnable pipeline and baseline signals, but it has no labelled benchmark, precision/recall measurements, calibration, live sensor integration, or evidence that its scores generalize. Scores are points, never probabilities.

## Next experiment

1. Define a controlled lab and document its assets, event sources, and authorization windows.
2. Collect a labelled dataset containing benign administration, approved scanning, and safe synthetic suspicious sequences. Do not execute real attacks.
3. Freeze train/validation splits by time or scenario to reduce leakage.
4. Compare (a) single-event threshold rules and (b) the AEGIS correlation rules on the same records.
5. Report precision, recall, false alerts per host-day, detection delay, missing-data behavior, and confidence intervals. Publish configs and anonymized/reproducible generators.
6. Record failure cases and revise thresholds only in a new, documented experiment.

No research result should be claimed until this experiment is run and independently reproducible.
