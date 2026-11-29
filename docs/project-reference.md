# Earlier project reference

Preserved from the README at `66bbc67f2bf7f902339d6e9688505964d79c605e`. This is historical reference material, not the current setup or verification record. Statements about live deployment, test counts, completed integrations and future features may be stale. Use the [current README](../README.md) and reviewed documents for current source-backed status. Credential examples and private addresses have been omitted.

# SentinelFlow | Security incident triage demo

What happens between a suspicious login and a decision to contain it? SentinelFlow is a local SOC workflow demo that correlates events, explains an incident’s risk and records the response decision.

## Follow one incident

1. Open the local dashboard and inspect the seeded login scenario.
2. Open its incident to review the underlying events, severity and proposed playbook.
3. Use the demo analyst roles to review the decision and inspect its audit trail. Containment records represent simulated actions in SQLite.

## Run locally

From the repository root on Windows, with Python installed:

~~~powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1
~~~

Open [the dashboard](http://127.0.0.1:8000/) or [the API documentation](http://127.0.0.1:8000/docs). The default configuration seeds demonstration events. See [.env.example](../.env.example) for configuration and [the architecture reference](../ARCHITECTURE.md) for endpoints and storage.

## How it fits together

The FastAPI service accepts normalized events. The detection module groups related activity, scores the incident and drafts a playbook. The API checks the actor’s role when processing response decisions. The browser dashboard reads the resulting incident and action history.

- [Detection and playbooks](../app/detection.py)
- [API and workflow](../app/main.py)
- [SQLite storage](../app/database.py)
- [Labeled benchmark cases](../evaluation/benchmark.csv)

## Verification and limits

~~~powershell
.\.venv\Scripts\python -m pytest -q
~~~

Tests cover duplicate ingestion, role permissions, simulated response, manager review and fallback to cached MITRE data. The benchmark is a set of labeled demonstration scenarios. Field detection performance and production identity controls require separate validation. Keep the demo on loopback with synthetic events. A useful next artifact is one annotated incident showing the source events, score explanation and final decision.

Project repository maintained under [sob3rnull](https://github.com/sob3rnull/sentinalflow).

---

## Detailed project reference

SentinelFlow is a working, single-service Security Operations Center (SOC) and SOAR
(Security Orchestration, Automation and Response) demonstration platform. It ingests
normalized security logs, correlates them into risk-scored incidents, maps observed
behavior to MITRE ATT&CK, enriches indicators with threat intelligence, and drives
those incidents through an analyst workflow (L1 → L2 → Manager) that can end in an
**approval-gated, simulated** containment action (block an IP, quarantine a host,
disable a user).

> **Nothing in this project touches a real firewall, EDR agent, or identity
> provider.** Every containment action is written to SQLite and shown in the UI as
> "simulated." This is intentional — SentinelFlow is a teaching / portfolio project
> that proves out the *workflow* of a SOC, not a production security control plane.

For an exhaustive, file-by-file technical reference (every endpoint, every table,
every detection formula, every state machine, every frontend view) intended for
engineers and for AI coding assistants working in this repo, see
**`docs/ARCHITECTURE.md` (historical path: `docs/ARCHITECTURE.md`; absent from this snapshot)**. This README is the fast path to
running the project and understanding what it does; ARCHITECTURE.md is the deep
reference.

---

## What it actually does, in one paragraph

A log source (a demo generator, a test script, or a connector you configure) posts
JSON events to `POST /api/events`. Each event is validated, normalized, stored, and
run through a small set of hand-written correlation rules in `app/detection.py`
(five failed VPN logins in 10 minutes, a successful login right after a run of
failures, an encoded PowerShell command, an EDR malware alert, a large outbound
transfer, a port scan, mass file encryption). A matching rule creates or updates a
risk-scored **incident**, tags it with a MITRE ATT&CK technique, and auto-writes a
draft **response playbook** for it. Analysts (simulated via three switchable demo
identities — L1, L2, Manager) triage the incident, leave notes, and either escalate
it or — if their role and the incident's risk score allow it — run a playbook or take
a direct containment action. Every state change is written to an append-only audit
log. A dashboard, incident list, event stream, MITRE catalog, playbook library,
response-state view, connector manager, and audit log are all served from one static
JS single-page app at `/`.

## Feature list

- REST + batch log ingestion with idempotent, client-supplied event IDs
- Rule-based detection and correlation engine (7 built-in detections)
- Automatic incident creation/merging keyed by a per-rule "fingerprint"
- Auto-generated, incident-specific response playbooks with a "why this score"
  explanation endpoint
- Role-aware permission model (SOC L1 / SOC L2 / SOC Manager) enforced server-side
- Approval-gated simulated response actions: block IP, quarantine host, disable user
- L2/Manager verdict workflow (confirm containment vs. release as false positive)
- MITRE ATT&CK synchronization from the official TAXII 2.1 API, with a GitHub STIX
  bundle fallback and a built-in 7-technique offline catalog
- Optional live AbuseIPDB IP-reputation enrichment, cached in SQLite
- Pull-based JSON connectors for external log sources
- A dynamic, rotating demo-data generator (4 attack scenarios + 14 benign templates)
  used for both `POST /api/demo/events` and a standalone connector test feed
- Full audit trail (actor, action, entity, details, timestamp) for every mutation
- A labeled detection-accuracy benchmark (`evaluation/`) exposed at `/api/evaluation`
- A dependency-free static SOC console (vanilla HTML/CSS/JS, hash-routed SPA)
- Automated API test suite (`tests/test_soc.py`, 15 tests) using FastAPI's TestClient
- Docker/Compose packaging

## Quick start

Requires Python 3.12+ (the Docker image uses 3.13).

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m uvicorn app.main:app --reload
```

Windows users can also run `powershell -ExecutionPolicy Bypass -File .\run.ps1`.

Then open:

| What | Where |
| --- | --- |
| SOC dashboard (SPA) | <http://127.0.0.1:8000/> |
| Interactive API docs (Swagger UI) | <http://127.0.0.1:8000/docs> |
| Health check | <http://127.0.0.1:8000/api/health> |

The first startup auto-seeds a small demonstration dataset (a brute-force-then-login
scenario, a PowerShell alert, a malware alert, a port scan, and a data-exfiltration
event) via `SOC_AUTO_SEED=true` (the default). Use **Reset demo** in the dashboard's
side drawer at any time to restore that seed state and clear anything generated
since.

### Run with Docker

```bash
docker compose up --build
```

This builds the image from `Dockerfile`, exposes port 8000, and persists the SQLite
database in a named volume (`sentinelflow-data`). Set `ABUSEIPDB_API_KEY` in your
shell (or a `.env` file next to `compose.yaml`) before running to enable live IP
reputation checks.

### Run the tests

```bash
python -m pytest -q
```

### Measure detection accuracy

```bash
python evaluation/measure_accuracy.py
```

Runs the labeled cases in `evaluation/benchmark.csv` through the real ingestion and
detection code path (in a temporary SQLite database, so your working data is
untouched) and reports accuracy, precision, recall, F1, false-positive rate, and a
confusion matrix. The same numbers are surfaced live on the dashboard via
`GET /api/evaluation`.

## A five-minute guided tour

1. **Overview** — event/incident/critical/contained counts, a severity breakdown, a
   24-hour event timeline, and the priority incident queue.
2. Open the seeded critical incident (brute-force → successful login). Review its
   linked evidence events, MITRE mapping (T1078 Valid Accounts), and the
   plain-language **risk explanation** (score, factors, and the exact formula that
   produced it).
3. Add an analyst note, then either escalate it or (switch to an L2/Manager
   identity first — see below) block the source IP.
4. Open **Response state** to see the simulated firewall/EDR control list.
5. Open **Playbooks**, pick an eligible incident, and run its auto-generated,
   approval-gated response playbook. Click **View diagram** for a generated SVG flow
   of that playbook's steps.
6. Open **Audit history** — every action above appears here with an actor and a
   timestamp.
7. Open **MITRE ATT&CK** and click sync to pull the live Enterprise ATT&CK catalog
   (falls back to the bundled offline copy if MITRE's services are unreachable).
8. Open **Event stream** and generate a fresh batch of 20–100 demo events. Each
   request rotates through one of four attack scenarios (credential compromise,
   endpoint execution, network discovery + exfiltration, ransomware) mixed with 14
   kinds of benign telemetry, and automatically drives any resulting suspicious /
   malicious / critical incidents into simulated containment for L2/Manager review.

Use the **account switcher** in the top bar to change which analyst you're acting as
— this changes what the dashboard shows, which incidents are visible, and which
actions the server will actually allow:

| Identity | Role | Can do | Cannot do |
| --- | --- | --- | --- |
| Maya Chen | SOC L1 | Review, comment, classify, escalate | Approve containment or run playbooks |
| Alex Nguyen | SOC L2 | All of the above, plus contain and run playbooks for non-critical incidents | Approve or contain **critical** incidents |
| Sarah Mitchell | SOC Manager | Everything, including critical verdicts and critical playbooks | — |

## Sending your own events

```bash
curl -X POST http://127.0.0.1:8000/api/events \
  -H "Content-Type: application/json" \
  -d '{
    "event_id": "vpn-2026-00125",
    "timestamp": "2026-08-06T10:20:30Z",
    "source": "vpn",
    "event_type": "login_failure",
    "source_ip": "198.51.100.10",
    "destination_ip": "LAB_ADDRESS",
    "username": "administrator",
    "hostname": "vpn-gateway-01",
    "severity": 5,
    "details": {"reason": "invalid_password", "threat_confidence": 85}
  }'
```

`POST /api/events/batch` accepts up to 1,000 events in one array. Detection rules,
scoring formulas, MITRE mappings, and every other API endpoint are documented
exhaustively in `docs/ARCHITECTURE.md` (historical path: `docs/ARCHITECTURE.md`; absent from this snapshot).

## Configuration

| Environment variable | Default | Description |
| --- | --- | --- |
| `SOC_DB_PATH` | `data/sentinelflow.db` | SQLite database file location |
| `SOC_AUTO_SEED` | `true` | Load the demo dataset into an empty database on startup |
| `ABUSEIPDB_API_KEY` | unset | Enables live `GET /api/threat-intel/{ip}` lookups |

## Project structure

```text
app/
  main.py       FastAPI app: routes, demo-data generator, MITRE sync, role checks
  detection.py  Correlation rules, risk scoring, playbook auto-generation
  database.py   SQLite schema, seed data (MITRE catalog + 3 static playbooks), audit()
  schemas.py    Pydantic request/response models
  static/       The SOC console: index.html + app.js + styles.css (no build step)
tests/
  test_soc.py   15 end-to-end API tests (FastAPI TestClient)
evaluation/
  benchmark.csv          Labeled attack/benign cases
  measure_accuracy.py    Runs the benchmark through the real detection engine
docs/
  ARCHITECTURE.md                       Full technical reference (this repo's "map")
  PROJECT_REPORT.md                     Academic-style project writeup
  SentinelFlow_SOC_Workflow_Presentation.pptx/.pdf   Slide deck
  build_presentation.py                 Script that generated the slide deck
Dockerfile, compose.yaml, run.ps1        Packaging and launch helpers
requirements.txt                        fastapi, uvicorn, pydantic, httpx, pytest
```

## Known limitations (by design)

This is a defensible MVP, not a production SIEM/SOAR. It intentionally has no
authentication (the "logged-in analyst" is just a client-side dropdown — see
`docs/ARCHITECTURE.md` (historical path: `docs/ARCHITECTURE.md`; absent from this snapshot)
for exactly what that means), no TLS termination, no queueing, and no real
integrations. A production build-out is discussed in
`docs/PROJECT_REPORT.md#future-improvements`.

## License / attribution

MITRE ATT&CK® content is retrieved from MITRE's TAXII/STIX distributions
(<https://attack.mitre.org/resources/attack-data-and-tools/>). IP reputation, when
enabled, is retrieved from the AbuseIPDB API (<https://docs.abuseipdb.com/>).
