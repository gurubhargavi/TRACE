# Prometheus monitoring mode

TRACE can collect a fixed set of bounded instant-vector queries from Prometheus
using its HTTP `GET /api/v1/query` API. It does not accept user-supplied PromQL,
call mutation endpoints, reload configuration, or write to the monitored
service. Requests have a configurable timeout, an eight-second total collection
budget, a 2 MiB response limit, and at most 250 samples per query. All seven
fixed queries filter samples that are stale (older than 120 seconds) or
future-dated; empty guarded queries are reported as missing-or-stale evidence.

## Modes and provenance

- **LIVE** means samples were retrieved from the configured running Prometheus
  source. LIVE is the default PROMETHEUS mode; `TRACE_PROMETHEUS_MODE=LIVE`
  can be set explicitly.
- **SYNTHETIC** means the selected fixture or local demonstration telemetry is
  artificial/test data. Explicitly select this mode for the local Compose
  demonstration even though Prometheus is running and scraping the service.
- **REPLAY** means a validated, bounded JSON snapshot was loaded from the
  configured replay path. The default is `data/replay_snapshot.json`;
  `TRACE_REPLAY_FILE` can select another file. The file must declare
  `mode: "REPLAY"`.

When PROMETHEUS is selected in Streamlit, an unset `TRACE_PROMETHEUS_MODE`
means LIVE. Set it to SYNTHETIC only for artificial or demonstration telemetry.
An invalid value is a configuration error; TRACE does not silently fall back.
For safety, `TRACE_PROMETHEUS_URL` accepts only a loopback HTTP(S) origin
(`localhost`, `127.0.0.1`, or `::1`) without credentials, query, or path.
Redirects are not followed. Remote Prometheus hosts are not supported by this
local dashboard.

The mode, source URL/path, Prometheus sample timestamp, and TRACE collection
timestamp are included in the investigation report. Missing metrics produce a
partial snapshot with warnings. An unavailable source produces an explicit
unavailable state; TRACE does not substitute fixture values in LIVE mode.
The dashboard's health-endpoint check indicates only that the health endpoint
responded. It is not a successful metric collection. Collection status,
queries attempted, signals received, and warnings are shown separately.
Sensitive label values, email addresses, and private IPv4 addresses are masked
before the adapter returns a snapshot. Label-based evidence IDs are derived
from the sanitized labels; IPv6 addresses, high-cardinality or sensitive
operational identifiers are not a complete PII-detection boundary.

## Run the local Windows demonstration

Prerequisites: Docker Desktop running with Docker Compose v2, and Python 3.13
with the TRACE dependencies installed.

From the repository root in PowerShell:

```powershell
docker compose config
docker compose up --build -d
Invoke-WebRequest http://127.0.0.1:8000/health
Invoke-WebRequest "http://127.0.0.1:8000/work?records=125"
Start-Sleep -Seconds 12
Invoke-WebRequest http://127.0.0.1:9090/-/healthy
```

The demo service increments counters and records request duration from actual
requests it handles. Its `/metrics` output is Prometheus exposition format.
The demonstration workload is synthetic, so leave TRACE in its default
`SYNTHETIC` Prometheus mode. To produce an observable failure, make an explicit
test request:

```powershell
try { Invoke-WebRequest "http://127.0.0.1:8000/work?fail=1" } catch { $_.Exception.Response.StatusCode }
```

The response is a requested demonstration failure; the service increments its
failure counter and updates the latest pipeline-success gauge based on that
request. This does not modify any external system.

In another PowerShell window:

```powershell
$env:TRACE_PROMETHEUS_URL = "http://127.0.0.1:9090"
$env:TRACE_PROMETHEUS_MODE = "SYNTHETIC"
.\.venv\Scripts\python.exe -m streamlit run frontend\app.py
```

Choose **PROMETHEUS** and **Collect & Investigate Prometheus**. This performs
the fixed read-only API queries and runs usable samples through the
investigation engine. The report and dashboard show mode, collection status,
query/sample counts, timestamps, warnings, detection, severity, and source.
The Compose service is a synthetic workload; keep this source explicitly
labelled `SYNTHETIC`. For actual non-synthetic telemetry, configure a trusted
endpoint and set:

```powershell
$env:TRACE_PROMETHEUS_URL = "http://127.0.0.1:9090"
$env:TRACE_PROMETHEUS_MODE = "LIVE"
```

The URL is environment-configurable; changing Python source is not required.

Replay mode uses `data/replay_snapshot.json` by default. Set
`TRACE_REPLAY_FILE` to select another `MonitoringSnapshot` JSON file with
`mode` set to `REPLAY`. TRACE reads that file only and rejects missing,
malformed, oversized, duplicate-key, incorrectly labelled, or
provenance-mismatched snapshots. It does not create a Prometheus client in
REPLAY mode. Sample timestamps, original collection time, metric values,
source, and non-sensitive labels are retained; all signals and the snapshot
are marked `REPLAY`.

To create a safe replay copy from a usable LIVE collection:

```powershell
$env:TRACE_PROMETHEUS_URL = "http://127.0.0.1:9090"
$env:TRACE_PROMETHEUS_MODE = "LIVE"
.\.venv\Scripts\python.exe -m backend.cli capture-replay --output live-capture.json
$env:TRACE_REPLAY_FILE = "$PWD\outputs\live-capture.json"
$env:TRACE_PROMETHEUS_MODE = "LIVE"
.\.venv\Scripts\python.exe -m streamlit run frontend\app.py
```

Select REPLAY in the dashboard. The capture command queries only the fixed
read-only API, converts the retrieved snapshot without changing sample or
collection timestamps or source, and sets the snapshot and every signal to
REPLAY. It writes exclusively under `outputs/` and refuses to overwrite a
file. Sensitive values are masked. Partial snapshots with usable samples may
be replayed with their warnings intact; unavailable/empty collections are not
captured.

To stop the local stack:

```powershell
docker compose down
```

## Current limitations

- The adapter uses fixed demonstration metric names and fixed PromQL. Other
  Prometheus deployments need a separately reviewed metric mapping.
- `increase(...[5m])` may return no sample until Prometheus has scraped enough
  data; TRACE surfaces this as missing evidence.
- The Compose target is a synthetic demo service and is never labelled LIVE by
  default.
- The adapter has no authentication configuration and intentionally accepts
  only loopback endpoints. Do not expose the demo ports to an untrusted
  network.
- Docker, container connectivity, and a real Prometheus server must be
  available to perform an end-to-end live-container verification.
- A REPLAY capture is an offline copy, not a second distinct incident; the
  metrics and source timestamps remain the same.
