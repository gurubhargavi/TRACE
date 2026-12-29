# TRACE Submission Package

TRACE is a read-only, evidence-grounded incident detection and diagnosis
platform with a structured Level 2 remediation and human-approval package.

## Package Contents

- `docs/` — demo guide, technical design, usage declaration, dashboard guide,
  and Prometheus guide.
- `evidence/` — replay snapshot and representative synthetic incident inputs.
- `outputs/` — generated schema-mismatch report sample.
- `config/` — Docker Compose and Prometheus scrape configuration.
- `TEST_RESULTS.md` — actual verification results.

## Verified Status

- Application startup: passed
- Synthetic mode: passed
- Prometheus LIVE collection: passed against the local demo stack
- Replay mode: passed
- Source switching: passed
- Level 1 investigation: passed
- Level 2 package generation and safety gate: passed
- Dark and light themes: passed
- Read-only and report/export behavior: passed

This package excludes `.venv`, caches, secrets, `.env` files, Git metadata,
and generated transient browser files.
