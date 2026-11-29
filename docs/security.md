# Security considerations

This is a source-based review of `66bbc67f2bf7`, prepared 29 November 2026; it is not a security certification or exhaustive penetration test.

## Trust boundaries

- Run on loopback with synthetic data until authenticated identity and endpoint authorization are implemented.
- A database audit log is not automatically tamper-proof.
- Outbound connector URLs need a dedicated trust-boundary review before remote use.

## Known implementation limits

- Actor and declared role are client-provided; _effective_role accepts them without authenticating a principal.
- Containment updates SQLite; it does not control a firewall, EDR or identity provider.
- The original README linked to a nonexistent docs/ARCHITECTURE.md; this documentation now links to the existing root ARCHITECTURE.md.

## Evidence

- [app/main.py](../app/main.py) — API, demo identities, enrichment and response workflow.
- [app/detection.py](../app/detection.py) — Correlation rules, scores and playbooks.
- [app/database.py](../app/database.py) — SQLite schema and audit records.
- [app/static/app.js](../app/static/app.js) — Browser console.
- [tests/test_soc.py](../tests/test_soc.py) — API workflow tests.
- [evaluation/benchmark.csv](../evaluation/benchmark.csv) — Labeled demonstration cases.

## Verification still required

tests/test_soc.py exercises ingestion and response decisions. The benchmark measures curated cases, not field performance.

Prioritize authenticated identities and rejection tests for forged roles; then add one annotated incident walkthrough.

Do not put credentials, real personal records or internal topology into public issues or demonstration artifacts. Report suspected sensitive-data exposure privately to the maintainers; no dedicated security contact or response SLA is asserted here.
