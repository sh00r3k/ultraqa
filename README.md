# ultraQA

[![CI](https://github.com/sh00r3k/ultraqa/actions/workflows/ci.yml/badge.svg)](https://github.com/sh00r3k/ultraqa/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

ultraQA is an open-source QA agent for development environments. It runs
bounded sweeps against a system under test (SUT), compares observations with
the application's specification, and records deduplicated findings. The
bundled route catalog is an example for a Telegram Mini App. Adapt
[catalog.py](src/ultraqa_agent/catalog.py) for your application.

## Architecture

```mermaid
flowchart LR
    Specs["Specification files"] --> Index["Postgres spec index"]
    Index --> Tool["spec_lookup"]
    Tool --> Loop["Bounded QA sweep"]
    Loop --> Guard["Method, route and host policy"]
    Guard --> SUT["Development application"]
    Loop --> Findings["Findings and coverage"]
    Browser["Standalone Playwright crawler"] --> SUT
```

- Startup requires `ENV=dev` and an explicit host-and-port allowlist. The HTTP
  tool checks the target and rejects writes by default. Use a disposable,
  non-admin SUT account. Episodes have step and cost limits.
- `spec_lookup` reads specification passages from ultraQA's own PostgreSQL
  index. `report_finding` records observed behavior and its spec reference.
  A generic read-only tool for querying the SUT database is unimplemented.
- The optional [Playwright crawler](docs/crawler-full-coverage-brief.md) records
  UI findings and build-specific coverage. The application discovers
  Playwright and Chrome DevTools MCP tool schemas when configured. The ReAct
  executor currently lacks MCP dispatch, so leave those endpoints unset for
  API sweeps. The standalone crawler has its own browser network access.

## Quickstart

Run the Python test suite with no SUT, gateway, browser, or database:

```bash
uv sync --locked --python 3.12
uv run --locked pytest -q
```

To run the API with Compose, copy [env.example](env.example) to `.env`. Set
`POSTGRES_PASSWORD` and `JWT_SECRET`. Set `SUT_NETWORK` to the existing
container network for your development SUT, then set `SUT_BASE_URL`,
`SUT_FRONTEND_URL`, and `SUT_ALLOWLIST` to the development targets on that
network. Compose provisions ultraQA's PostgreSQL and Redis services.

```bash
docker compose up --build -d
curl --fail http://127.0.0.1:8007/healthz
```

For sweeps, configure an OpenAI-compatible gateway with `LLM_BASE_URL`,
`LLM_MODEL`, and any required `LLM_API_KEY`. Set `SUT_USER_TOKEN` for
authenticated reads. To index Markdown or text specs, set
`ORACLE_DOCS_HOST_PATH` to their directory and `ORACLE_SPEC_PATH=/oracle`.
Scheduled sweeps are off in the example configuration. With an ultraQA
admin bearer token, use `POST /scan` for a manual sweep, `GET /findings` for
results, and `GET /coverage` for the coverage map.

For MCP clients, [mcp/server.py](mcp/server.py) exposes findings, coverage, and
manual sweeps over stdio. Launch it with
`uv run --locked python mcp/server.py` and set `ULTRAQA_BASE_URL` and
`ULTRAQA_TOKEN` in the client environment.

## Checks

The locked Python environment installs [agentkit](vendor/agentkit/) from
this checkout. CI runs these commands from the repository root:

```bash
uv run --locked ruff check src tests
uv run --locked ruff format --check src tests
uv run --locked mypy src
uv run --locked pytest tests -q
```

## Design Decisions & Trade-offs

The sweep needs both an observation and a spec passage to support a finding. Indexing the spec adds an ingestion step but gives reviewers a reference they can check. A bounded episode caps spend and work per run. The standalone crawler has its own network path, so its environment needs independent egress controls.

## Reproducible verification

Run from the repository root. [Source revision `e3b7a3f`](https://github.com/sh00r3k/ultraqa/tree/e3b7a3fcf1edc70f5afacb9bd7791a5cfdc529c3) · [CI recipe](.github/workflows/ci.yml) · [Passing run](https://github.com/sh00r3k/ultraqa/actions/runs/47220929595)

| Check | Command | Expected result |
| --- | --- | --- |
| Offline test cases (Python 3.12, after `uv sync --locked --python 3.12`) | `uv run --locked pytest tests -q` | 72 cases including parameterized severity values |
| Type contracts | `uv run --locked mypy src` | Exit 0 |

See the [Apache 2.0 license](LICENSE).
