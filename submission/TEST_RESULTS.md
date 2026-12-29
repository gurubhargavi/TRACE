# TRACE Verification Results

Verification date: 2026-12-29

## Test Suite

- Command: `python -m pytest -q`
- Environment: Windows, local Docker demo stack, Prometheus at
  `http://127.0.0.1:9090`
- Result: **222 passed, 121 subtests passed, 0 failed**

## Compilation

- Command: `python -m compileall -q backend frontend demo tests`
- Result: passed
- `git diff --check`: passed

## Docker and Prometheus

- Docker Compose configuration parsed successfully.
- Demo service and Prometheus containers were healthy.
- Prometheus health endpoint returned HTTP 200.
- The demo returned a normal HTTP 200 workload response.
- An intentional demo failure returned HTTP 500 and was counted by the demo
  service.
- Live collection returned seven fixed signals with no warnings.
- Live investigation completed with:
  - status: `confirmed_incident`
  - category: `pipeline_execution_failure`

## Replay

- Default snapshot: `data/replay_snapshot.json`
- Signals: 7
- Snapshot status: `connected`
- Investigation result: `normal` / `healthy_system`
- Replay did not fall back to synthetic incident bundles.

## Synthetic

- Representative incident: `schema_mismatch.json`
- Detection: `confirmed_incident`
- Category: `schema_mismatch`
- Level 2 package: two proposals, `execution_blocked=True`

## Evaluation

- Command: `python -m backend.evaluation --suite all`
- 24 scenarios evaluated.
- Detection accuracy: 17/19 (89.47%)
- Precision: 13/13 (100%)
- Recall: 13/15 (86.67%)
- False-positive rate: 0/4 (0%)
- Severity accuracy: 6/6 (100%)
- Failure-domain classification: 15/15 (100%)
- Evidence relevance F1: 14/14 (100%)
- Provenance completeness: 35/35 (100%)
- Root-cause accuracy and confidence calibration remain unavailable from the
  small synthetic suite and are not claimed.

## Browser Verification

- Browser: local Streamlit with live Playwright controls
- Synthetic mode: completed
- Prometheus mode: completed
- Replay mode: completed
- Dark theme: rendered
- Light theme: rendered
- Expanded synthetic dropdown: readable, with dark navy text on a white/light
  surface
- Source switching: verified in browser
- 3D evidence view: rendered with no fabricated dependency edges for fixtures
  that contain none
