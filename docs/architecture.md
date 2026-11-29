# Architecture

Reviewed 29 November 2026 at `66bbc67f2bf7`.

A local SOC workflow demonstration that correlates normalized events into incidents and records analyst review and simulated containment.

## Component and data flow

```mermaid
flowchart LR
  E["JSON events"] --> A["FastAPI"] --> D["Detection rules"]
  D --> S["SQLite incidents and playbooks"]
  U["Browser console"] --> A
  A --> R["Role checks and simulated actions"] --> S
  A -. optional .-> I["MITRE and reputation services"]
```

- [app/main.py](../app/main.py) — API, demo identities, enrichment and response workflow.
- [app/detection.py](../app/detection.py) — Correlation rules, scores and playbooks.
- [app/database.py](../app/database.py) — SQLite schema and audit records.
- [app/static/app.js](../app/static/app.js) — Browser console.
- [tests/test_soc.py](../tests/test_soc.py) — API workflow tests.
- [evaluation/benchmark.csv](../evaluation/benchmark.csv) — Labeled demonstration cases.

## Runtime and dependencies

Python, FastAPI, Pydantic, SQLite, vanilla JavaScript, Docker Compose.

Use .env.example as a configuration reference. SOC_AUTO_SEED enables synthetic events; optional reputation credentials are not needed for the core demo. The plain Python application reads process environment variables; do not assume every launch method loads .env.

## Boundaries and limitations

- Actor and declared role are client-provided; _effective_role accepts them without authenticating a principal.
- Containment updates SQLite; it does not control a firewall, EDR or identity provider.
- The original README linked to a nonexistent docs/ARCHITECTURE.md; this documentation now links to the existing root ARCHITECTURE.md.

See [security](security.md) for trust boundaries and [design decisions](design-decisions.md) for trade-offs.

## Detailed existing reference

[Root architecture reference](../ARCHITECTURE.md). Its statements should be read with the demo-identity limitation above.
