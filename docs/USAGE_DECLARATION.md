# TRACE — Resource & Usage Declaration

This document records actual model, token, tool, dependency, and external
service usage for the TRACE application runtime.

## 1. Runtime AI / Model Usage

| Item | Actual Value |
| --- | --- |
| LLM / Generative Model Name | **None** (deterministic rule-based engine) |
| Model Invocations per Investigation | **0** |
| Token Usage (Input / Output) | **0 / 0** |
| External AI API Calls | **0** |
| Chain-of-Thought Exposure | None (structured evidence-cited traces only) |

TRACE displays measured wall-clock execution duration (`ms`) and exact tool
call count for each investigation inside the Command Center UI.

## 2. Read-Only Evidence Tool Usage

Each investigation calls at most **6** allowlisted, in-process, read-only tools
(each called at most once per run):

1. `logs.search`
2. `metrics.inspect`
3. `metadata.compare`
4. `dependencies.inspect`
5. `config_history.compare`
6. `code_history.inspect`

Default safety bounds: 6 steps max, 6 tool calls max, 500 evidence records max,
10 seconds max, 1 MiB input evidence max.

## 3. External Services

| Service | Usage | Required? |
| --- | --- | --- |
| Local Prometheus (`127.0.0.1:9090`) | Optional loopback HTTP GET-only scraping via `/api/v1/query` and `/-/healthy` | Optional (PROMETHEUS mode only) |
| Local Demo Service (`127.0.0.1:8000`) | Optional Docker Compose workload emitting real request/failure metrics | Optional (demo traffic only) |
| Remote Cloud / External APIs | **None** | No |

## 4. Core Python Dependencies

Declared in `requirements.txt`:

- `pydantic>=2,<3` (MIT License) — strict runtime schema validation and immutability
- `streamlit>=1.41,<2` (Apache-2.0 License) — interactive dashboard interface

Key transitive/installed packages verified in `.venv`:

- `altair` 6.4.0 (BSD-3-Clause) — real-data monitoring and investigation charts
- `pytest` 9.2.0 (MIT) — test runner (dev/test only)
- Python standard library (`http`, `urllib`, `json`, `hashlib`, `pathlib`, `threading`, `unittest`)

## 5. Development Honesty Note

No fake metrics, fake token statistics, fake model names, or fabricated
monitoring samples are emitted anywhere by the TRACE runtime.
