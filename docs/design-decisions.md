# Design decisions

## Evidence and interpretation

Observed design: a single service and SQLite make the workflow easy to run. Simulated response keeps demonstration actions separate from real infrastructure. Retrospective trade-off: lower setup cost, but no evidence of horizontally scalable operation.

## Source anchors

- [app/main.py](../app/main.py) — API, demo identities, enrichment and response workflow.
- [app/detection.py](../app/detection.py) — Correlation rules, scores and playbooks.
- [app/database.py](../app/database.py) — SQLite schema and audit records.
- [app/static/app.js](../app/static/app.js) — Browser console.
- [tests/test_soc.py](../tests/test_soc.py) — API workflow tests.
- [evaluation/benchmark.csv](../evaluation/benchmark.csv) — Labeled demonstration cases.

## Trade-offs visible in the implementation

- Actor and declared role are client-provided; _effective_role accepts them without authenticating a principal.
- Containment updates SQLite; it does not control a firewall, EDR or identity provider.
- The original README linked to a nonexistent docs/ARCHITECTURE.md; this documentation now links to the existing root ARCHITECTURE.md.

## Proposed improvement

Prioritize authenticated identities and rejection tests for forged roles; then add one annotated incident walkthrough.

This proposal is retrospective reviewer analysis, not an accepted roadmap or an implemented feature. No record proving a comparison with unspecified alternative technologies was found in the reviewed material. Existing project guides remain the source for any explicitly documented original rationale.
