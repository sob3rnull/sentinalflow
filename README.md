# SentinelFlow — SOC workflow demo

A local SOC workflow demonstration that correlates normalized events into incidents and records analyst review and simulated containment.

**Status:** Prototype or proof of concept. Source reviewed on 29 November 2026 at `66bbc67f2bf7`. This status does not imply production readiness.

[Architecture](docs/architecture.md) · [Development log](docs/development-log.md) · [Design decisions](docs/design-decisions.md) · [Security](docs/security.md) · [Earlier project reference](docs/project-reference.md)

## What is implemented

| Location | Responsibility |
|---|---|
| [app/main.py](app/main.py) | API, demo identities, enrichment and response workflow |
| [app/detection.py](app/detection.py) | Correlation rules, scores and playbooks |
| [app/database.py](app/database.py) | SQLite schema and audit records |
| [app/static/app.js](app/static/app.js) | Browser console |
| [tests/test_soc.py](tests/test_soc.py) | API workflow tests |
| [evaluation/benchmark.csv](evaluation/benchmark.csv) | Labeled demonstration cases |

**Stack:** Python, FastAPI, Pydantic, SQLite, vanilla JavaScript, Docker Compose.

## Setup and run

Commands below start in the repository root unless an explicit directory change is shown.

Use .env.example as a configuration reference. SOC_AUTO_SEED enables synthetic events; optional reputation credentials are not needed for the core demo. The plain Python application reads process environment variables; do not assume every launch method loads .env.

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1
# In a second terminal:
.\.venv\Scripts\python -m pytest -q
```

## Verification

tests/test_soc.py exercises ingestion and response decisions. The benchmark measures curated cases, not field performance.

Audit run: 15 tests passed with external network connections blocked; two dependency deprecation warnings remain.

## Known limitations

- Actor and declared role are client-provided; _effective_role accepts them without authenticating a principal.
- Containment updates SQLite; it does not control a firewall, EDR or identity provider.
- The original README linked to a nonexistent docs/ARCHITECTURE.md; this documentation now links to the existing root ARCHITECTURE.md.

## Proposed next step

Prioritize authenticated identities and rejection tests for forged roles; then add one annotated incident walkthrough.

## License

No project license file is present at the repository root in this snapshot. No new license has been selected; retain all existing third-party notices.

## Existing demonstration material

- [Existing presentation](docs/SentinelFlow_SOC_Workflow_Presentation.pdf) — retained artifact; not a fresh audit result.
