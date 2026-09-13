# SentinelFlow SOC — Architecture & System Reference

This document is the exhaustive technical map of the SentinelFlow codebase. It is
written to be useful to a human engineer picking up the project cold, and equally to
an AI coding assistant that needs full context before editing the code — every table
column, every endpoint, every scoring formula, and every state transition the code
actually implements is described here, not aspirational design.

If something in this document and the code ever disagree, the code is correct —
please re-sync this document in the same change.

## Table of contents

1. [High-level architecture](#high-level-architecture)
2. [Request lifecycle: from raw log to contained incident](#request-lifecycle-from-raw-log-to-contained-incident)
3. [Data model (SQLite schema)](#data-model-sqlite-schema)
4. [Detection engine](#detection-engine)
5. [Risk scoring and the "explain" endpoint](#risk-scoring-and-the-explain-endpoint)
6. [Incident lifecycle (state machine)](#incident-lifecycle-state-machine)
7. [Playbooks: static vs. auto-generated](#playbooks-static-vs-auto-generated)
8. [Role-based access control](#role-based-access-control)
9. [Full API reference](#full-api-reference)
10. [MITRE ATT&CK synchronization](#mitre-attck-synchronization)
11. [Threat intelligence (AbuseIPDB)](#threat-intelligence-abuseipdb)
12. [Pull connectors](#pull-connectors)
13. [Demo data generator](#demo-data-generator)
14. [Frontend (static SOC console)](#frontend-static-soc-console)
15. [Audit logging conventions](#audit-logging-conventions)
16. [Testing and the accuracy benchmark](#testing-and-the-accuracy-benchmark)
17. [Packaging, configuration, and deployment](#packaging-configuration-and-deployment)
18. [Security model and known limitations](#security-model-and-known-limitations)
19. [File-by-file map](#file-by-file-map)
20. [Notes for anyone (or any AI) modifying this code](#notes-for-anyone-or-any-ai-modifying-this-code)

---

## High-level architecture

SentinelFlow is a **modular monolith**: one FastAPI process, one SQLite database,
one static frontend bundle, served together. There is no build step, no separate
frontend service, and no message queue. This is a deliberate choice for an
academic/portfolio MVP — the code is organized so that ingestion, detection,
intelligence enrichment, case management, and response are distinct modules that
*could* be split into services later without changing the conceptual data flow.

```text
                    ┌─────────────────────────────────────────┐
                    │           External log sources            │
                    │  (demo generator, curl, connectors, tests) │
                    └───────────────────┬─────────────────────┘
                                         │ JSON events
                                         ▼
                    ┌─────────────────────────────────────────┐
                    │   FastAPI app (app/main.py)                │
                    │   - Pydantic validation (schemas.py)       │
                    │   - Routing, RBAC checks, demo endpoints   │
                    └───────────────────┬─────────────────────┘
                                         │ EventInput
                                         ▼
                    ┌─────────────────────────────────────────┐
                    │   Detection engine (app/detection.py)      │
                    │   - ingest_event(): 7 correlation rules    │
                    │   - fingerprint-based incident upsert      │
                    │   - MITRE technique tagging + risk scoring │
                    │   - auto-writes a response playbook        │
                    └───────────────────┬─────────────────────┘
                                         │
                    ┌────────────────────┼────────────────────┐
                    ▼                    ▼                    ▼
        ┌───────────────────┐ ┌───────────────────┐ ┌───────────────────┐
        │ SQLite persistence  │ │ Threat-intel cache  │ │ MITRE technique     │
        │ (app/database.py)   │ │ (threat_intel table)│ │ catalog (cached +   │
        │ events, incidents,  │ │ populated by         │ │ TAXII/STIX synced)  │
        │ actions, playbooks, │ │ AbuseIPDB lookups    │ │                     │
        │ audit_log, ...      │ │                      │ │                     │
        └───────────────────┘ └───────────────────┘ └───────────────────┘
                    │
                    ▼
        ┌─────────────────────────────────────────────────────┐
        │ SOC analyst workflow (L1 → L2 → Manager)               │
        │ triage → escalate → approve playbook / take action     │
        │ enforced server-side in main.py (see RBAC section)     │
        └───────────────────┬─────────────────────────────────┘
                             │ simulated only
                             ▼
        ┌─────────────────────────────────────────────────────┐
        │ Simulated response: blocklist / quarantines tables     │
        │ + a row in audit_log for every action                  │
        └─────────────────────────────────────────────────────┘

        Everything above is exposed as JSON over REST and rendered by:
        app/static/{index.html, app.js, styles.css}  — a hash-routed vanilla-JS SPA
```

**Runtime dependencies**: FastAPI, Uvicorn, Pydantic v2, HTTPX (outbound calls to
MITRE's TAXII API, the GitHub STIX mirror, AbuseIPDB, and user-configured connector
URLs), and the Python standard library's `sqlite3`. No ORM is used — all SQL is
hand-written in `database.py` and inline in `main.py`/`detection.py`.

**Process model**: `app.main:app` is a single ASGI app. `lifespan()` in `main.py`
runs `init_db()` (create tables + seed MITRE/playbook catalogs), optionally
`_seed_demo()` (if `SOC_AUTO_SEED=true`, the default), and `ensure_incident_playbooks()`
(backfills auto-generated playbooks for any incidents already in the DB) once at
startup.

## Request lifecycle: from raw log to contained incident

This is the single most important flow in the system. Walking through it end to end:

1. **A log arrives.** Something calls `POST /api/events` (or `/api/events/batch`,
   or a connector sync, or the demo generator) with a JSON body matching
   `EventInput` (see [schemas](#data-model-sqlite-schema)).
2. **Validation & normalization.** Pydantic validates types/ranges. A
   `field_validator` lower-cases and underscore-normalizes `source` and
   `event_type` (`"VPN Gateway"` → `"vpn_gateway"`).
3. **`ingest_event()` runs** (`app/detection.py`):
   - Generates a UUID `event_id` if the caller didn't supply one.
   - Inserts the event into the `events` table. If `event_id` already exists
     (a `UNIQUE` constraint), the insert is caught as `sqlite3.IntegrityError` and
     the function returns immediately with `"duplicate": true` — **ingestion is
     idempotent by client-supplied `event_id`.**
   - Writes an `audit_log` row (`event_ingested`).
   - Looks up (or infers from `details.threat_confidence`) a **threat-intelligence
     confidence score** for the event's `source_ip` via `_threat_confidence()`.
   - Runs the event through **seven independent `if` blocks**, one per detection
     rule (see [Detection engine](#detection-engine)). Each rule that fires calls
     `_upsert_incident()`.
4. **`_upsert_incident()`** either:
   - **Merges into an existing open incident** with the same *fingerprint* (see
     below) — bumping the score to `max(new, existing)`, recomputing severity,
     re-linking the triggering event, and (if the score now crosses 90) flipping
     status to `escalated`; or
   - **Creates a new incident row**, assigns it a human-readable `incident_no`
     (`INC-00001`, ...), and sets its initial `escalation_level` from score
     (`Manager` ≥ 90, `L2` ≥ 70, else `L1`).
   - Either way, it links the causing event(s) into `incident_events` and calls
     `_write_auto_playbook()` to draft/refresh a playbook for that incident.
5. **The API returns** `{"event_id", "event_uuid", "duplicate": false, "incidents": [...]}`
   — the list of incident IDs (new or updated) that this single event affected.
6. **An analyst (or the demo auto-responder) acts on the incident**: they can
   `PATCH` it (change status/classification/assignee), comment on it, or call
   `POST /api/incidents/{id}/actions` to escalate or contain it. Containment is
   gated by risk score (≥ 70) and by the caller's effective role (see
   [RBAC](#role-based-access-control)).
7. **Containment writes to `blocklist`/`quarantines`** and always writes an
   `actions` row and an `audit_log` row. Nothing outside SQLite is touched.
8. **Playbooks provide an alternative, multi-step path** to the same simulated
   actions, gated by `min_score`, `requires_approval`, and role, executed one step
   at a time via `run_playbook()`.

### What a "fingerprint" is and why it matters

Every detection rule constructs a `fingerprint` string that identifies *the thing
being detected*, not the individual event — e.g. `brute_force:198.51.100.10`,
`malware:FIN-WS-027:f4c3b00c-demo-sha256`, `ransomware:APP-SRV-02`. `_open_incident()`
looks for an existing incident with that exact fingerprint whose `status` is still
"active" (`new`, `assigned`, `investigating`, `contained`, or `escalated` — see
`ACTIVE_STATUSES` in `detection.py`). If found, the new detection **merges into it**
instead of creating a duplicate. This is what lets seven separate `login_failure`
events plus one `login_success` event collapse into a single incident that
transitions from T1110 (Brute Force) to T1078 (Valid Accounts) as the evidence
strengthens — the fingerprint (`brute_force:<ip>`) is identical for both rules.

Fingerprints are **not** reused once an incident is closed/resolved — a fresh
detection against the same indicator after closure opens a brand-new incident,
which is the correct behavior (closed cases shouldn't silently reopen).

## Data model (SQLite schema)

All tables are defined in `app/database.py::SCHEMA` and created with
`CREATE TABLE IF NOT EXISTS` inside `init_db()`, called once at process startup.
`init_db()` also runs three defensive `ALTER TABLE ... ADD COLUMN` statements for
the `playbooks` table (`auto_generated`, `incident_id`, `created_at`) so that a
database created by an older version of this code is upgraded in place rather than
requiring a migration tool.

### `events`
The raw, immutable log stream.

| Column | Type | Notes |
| --- | --- | --- |
| `id` | INTEGER PK | Internal surrogate key |
| `event_id` | TEXT, UNIQUE, NOT NULL | Client-supplied or server-generated UUID; the idempotency key |
| `timestamp` | TEXT (ISO-8601 UTC) | When the event occurred (caller-supplied, defaults to now) |
| `ingested_at` | TEXT (ISO-8601 UTC) | When SentinelFlow received it |
| `source` | TEXT | Normalized log source, e.g. `vpn`, `edr`, `firewall`, `proxy`, `dns`, `cloud`, `email`, `iam`, `dhcp`, `identity`, `database`, `windows` |
| `event_type` | TEXT | Normalized event type, e.g. `login_failure`, `process_start`, `malware_detected` |
| `source_ip`, `destination_ip` | TEXT, nullable | |
| `username`, `hostname` | TEXT, nullable | |
| `severity` | INTEGER (1–10) | Caller-supplied source severity, default 3 |
| `raw_json` | TEXT | The full validated `EventInput` (including `details`) serialized as JSON — this is where all rule-specific fields (`command`, `bytes_out`, `distinct_ports`, `malware_name`, `threat_confidence`, ...) actually live |

Indexes: `idx_events_time (timestamp DESC)`, `idx_events_ip_type (source_ip, event_type, timestamp)` — the second one is what makes the 10-minute brute-force window query fast.

### `incidents`
The case record. One row per fingerprint-per-active-lifecycle.

| Column | Type | Notes |
| --- | --- | --- |
| `id` | INTEGER PK | |
| `incident_no` | TEXT, UNIQUE | `INC-00001` style, assigned after insert using the new row's id |
| `fingerprint` | TEXT | See above — used to find the "same" incident again |
| `title`, `description` | TEXT | Human-readable, generated by the detection rule |
| `severity` | TEXT | `low` / `medium` / `high` / `critical` (derived from `score`) |
| `score` | INTEGER (0–100) | The risk score — see [scoring](#risk-scoring-and-the-explain-endpoint) |
| `confidence` | INTEGER | 40/65/85/95 banded value tied to severity |
| `classification` | TEXT | `informational` / `suspicious` / `malicious` / `critical`, or `false_positive` once released |
| `status` | TEXT, default `new` | See [lifecycle](#incident-lifecycle-state-machine) |
| `assigned_to` | TEXT, nullable | Free text, set via `PATCH` |
| `source_ip`, `username`, `hostname` | TEXT, nullable | Copied from the triggering event; used as containment targets |
| `mitre_tactic`, `mitre_technique_id`, `mitre_technique_name` | TEXT | E.g. `Credential Access`, `T1110`, `Brute Force` |
| `escalation_level` | TEXT, default `L1` | `L1` / `L2` / `Manager` — who currently owns it |
| `first_seen`, `last_seen` | TEXT (ISO-8601) | From the triggering event's timestamp, not ingestion time |
| `event_count` | INTEGER, default 1 | Incremented every time a new detection merges into this incident |
| `created_at`, `updated_at` | TEXT (ISO-8601) | |

Indexes: `idx_incidents_status (status, updated_at DESC)`, `idx_incidents_fingerprint (fingerprint, status)`.

### `incident_events`
Many-to-many join table linking every event that contributed evidence to an
incident (`incident_id`, `event_id` composite PK, both `ON DELETE CASCADE`).

### `actions`
An immutable log of every response action taken (via direct action or via a
playbook step). Columns: `id`, `incident_id` (FK, cascade), `action_type`
(`block_ip`, `quarantine_host`, `disable_user`, `escalate_l2`, `escalate_manager`,
`confirm_block`, `release_as_safe`, `mark_false_positive`, `release`, or a playbook
step name), `target`, `status` (`completed` or `skipped: <reason>`),
`initiated_by`, `details` (free-text reason), `created_at`.

### `blocklist`
The simulated firewall block list. `indicator` is `UNIQUE` — blocking the same IP
twice re-activates/updates the existing row via `ON CONFLICT ... DO UPDATE` rather
than erroring. `active` (0/1) is flipped off on release. `indicator_type` is always
`"ip"` in current code.

### `quarantines`
The simulated EDR/IAM control list — same `UNIQUE`-on-conflict pattern as
`blocklist`, keyed by `target` (a hostname or username) with `target_type` of
`"host"` or `"user"`.

### `audit_log`
Append-only. `actor` (a free-text string, e.g. `"Detection Engine"`,
`"Automated Response Engine"`, or an analyst's name/role string), `action` (an
event-name string, see [Audit logging conventions](#audit-logging-conventions)),
`entity_type` / `entity_id` (what the action was about), `details` (JSON, nullable),
`created_at`. This table is the system's only source of "who did what and when" and
is never updated or deleted, even by `POST /api/demo/reset`.

### `playbooks`
Both the three hand-authored template playbooks (seeded once by `init_db()`, see
`PLAYBOOKS` in `database.py`) and every auto-generated, incident-specific playbook
(written by `_write_auto_playbook()` in `detection.py`) live in this one table,
distinguished by `auto_generated` (0/1).

| Column | Notes |
| --- | --- |
| `id` | TEXT PK — `"pb-brute-force"` for templates, `"auto-inc-<incident_id>"` for generated ones |
| `name`, `description` | |
| `trigger_technique` | The MITRE technique ID this playbook is meant for |
| `min_score` | Incident's `score` must be ≥ this to execute (40/70/80/90 depending on rule) |
| `steps_json` | JSON array of step names, executed in order by `run_playbook()` |
| `requires_approval` | Always 1 in current code — kept as a column for future non-approval automation |
| `enabled` | Soft-delete flag; `POST /api/demo/reset` disables/deletes generated ones, never the 3 templates |
| `auto_generated` | 0 for templates, 1 for per-incident drafts |
| `incident_id` | NULL for templates; the owning incident for generated playbooks (one generated playbook per incident, upserted by `id`) |
| `created_at` | |

### `mitre_techniques`
The local ATT&CK cache: `technique_id` PK (e.g. `T1110`), `name`, `tactic`
(comma-joined if a technique spans several kill-chain phases), `description`,
`source_version` (`"built-in"` or the STIX `x_mitre_version`), `updated_at`. Seeded
with the 7 techniques in `BUILTIN_TECHNIQUES`; a full sync (`POST /api/mitre/sync`)
**replaces the entire table** with everything TAXII/GitHub returns (hundreds of
techniques), so the built-in 7 are only what a brand-new, offline install has.

### `connectors`
User-configured pull connectors: `name`, `source` (the value stamped onto events
pulled from this connector if they don't specify their own), `url`, `enabled`,
`last_sync`, `last_status` (free text, e.g. `"ok: 24 accepted, 0 rejected"` or
`"failed: <truncated error>"`), `created_at`.

### `threat_intel`
The AbuseIPDB cache: `indicator` PK, `provider` (`"AbuseIPDB"`), `confidence`
(0–100), `malicious` (1 if confidence ≥ 75), `details` (raw JSON API response),
`checked_at`.

## Detection engine

All detection logic lives in `ingest_event()` in `app/detection.py`, as seven
sequential, independent `if` checks against the just-inserted event (plus, for the
two correlation rules, a lookback query over `events`). **Every rule can be
suppressed** if `_is_authorized_activity(details)` returns true — see
[Authorized-activity suppression](#authorized-activity-suppression) below. All
seven rules run on *every* ingested event; an event can in principle trigger more
than one rule (e.g. a `login_success` with a huge `bytes_out` in the same payload —
uncommon in practice given the schema, but the code does not prevent it).

| # | Trigger condition | Correlation window | Fingerprint | MITRE | Base score formula |
| - | --- | --- | --- | --- | --- |
| 1 | `event_type == "login_failure"` and ≥5 `login_failure` events from the same `source_ip` | rolling 10 min | `brute_force:<source_ip>` | T1110 Brute Force / Credential Access | `min(82, 45 + failures*2 + (20 if intel≥75 else 0))` |
| 2 | `event_type == "login_success"` from an IP with ≥5 prior `login_failure` events | rolling 10 min | `brute_force:<source_ip>` (same fingerprint — merges rule 1's incident) | T1078 Valid Accounts / Initial Access | `min(100, 82 + min(10, failures) + (8 if intel≥75 else 0))` |
| 3 | `event_type` in `{process_start, powershell}` and `details.command` contains `-enc`, `frombase64string`, or `encodedcommand` (case-insensitive) | none | `encoded_powershell:<hostname or username or source_ip>` | T1059.001 PowerShell / Execution | fixed `78` |
| 4 | `event_type` in `{malware_detected, malware_alert}` | none | `malware:<hostname or source_ip>:<details.hash or "unknown">` | T1204.002 Malicious File / Execution | `max(82, severity*10)`, `+10` if `details.action` is `failed`/`not_blocked`/`allowed`, capped at 100 |
| 5 | `event_type` in `{network_connection, data_transfer}` and `details.bytes_out ≥ 50,000,000` | none | `exfiltration:<hostname or source_ip>` | T1048 Exfiltration Over Alternative Protocol | fixed `86` |
| 6 | `event_type == "port_scan"` **or** `details.distinct_ports ≥ 20` | none | `port_scan:<source_ip>` | T1046 Network Service Discovery | `62 + (15 if intel≥75 else 0)` |
| 7 | `event_type` in `{ransomware, mass_file_encryption}` | none | `ransomware:<hostname or source_ip>` | T1486 Data Encrypted for Impact / Impact | fixed `98` |

`intel` above is the threat-intelligence confidence (0–100) for the event's
`source_ip`, computed by `_threat_confidence()`: it first checks
`details.threat_confidence` on the event itself (so demo data and connectors can
supply a synthetic score), and if absent, looks up a **previously cached**
AbuseIPDB result for that IP in the `threat_intel` table. It does **not** make a
live AbuseIPDB call during ingestion — enrichment is a separate, explicit step
(`GET /api/threat-intel/{ip}`) whose cached result then feeds future detections.

### Authorized-activity suppression

`_is_authorized_activity(details)` returns true (suppressing that rule for that
event) only if the event's `details` object explicitly contains one of
`authorized`, `approved`, `allowlisted`, `known_test`, or `approved_job` set to
`true`, **or** a non-empty `change_ticket` string. This is deliberately narrow:
a low `severity` value or a recognizable hostname/username is *not* sufficient to
suppress a detection — suppression must be an explicit, auditable signal supplied
by the log source itself (e.g. a vulnerability-scanning job tagging its own scan
events).

## Risk scoring and the "explain" endpoint

Once a rule produces a `score` (0–100), `_severity(score)` in `detection.py` maps
it to a band:

| Score | `severity` | `classification` | `confidence` | Typical workflow |
| ---: | --- | --- | --- | --- |
| 0–39 | `low` | `informational` | 40 | Store and monitor |
| 40–69 | `medium` | `suspicious` | 65 | L1 investigation |
| 70–89 | `high` | `malicious` | 85 | L2 containment-eligible |
| 90–100 | `critical` | `critical` | 95 | Escalated to Manager |

When an incident already exists for a fingerprint and a new detection fires, the
incident's score becomes `max(new_score, existing_score)` — **scores only go up**
within the life of one incident; they never decrease as new evidence arrives.

`GET /api/incidents/{id}` includes a `risk_explanation` object, built by
`explain_incident_risk()` (also in `detection.py`). This function **re-derives a
human-readable explanation from the same observable factors the rule used** — it
is not a stored value, it is recomputed from the incident row and its linked
events every time the endpoint is called. Each MITRE technique gets its own
tailored explanation shape:

- `T1110` / `T1078`: failed-login count, threat-intel confidence, the literal
  arithmetic breakdown (e.g. `"min(100, 82 base + 5 failure correlation + 8 threat
  intelligence)"`)
- `T1059.001`: the offending command sample (truncated to 80 chars)
- `T1204.002`: EDR-reported severity and whether the containment action failed
- `T1048`: outbound MB transferred vs. the 50 MB threshold
- `T1046`: distinct ports scanned vs. the 20-port threshold, and whether the
  reputation bonus applied
- `T1486`: files modified and the new file extension observed
- anything else (a technique with no bespoke explanation branch): falls back to a
  generic "detection confidence" factor and the incident's stored `description`

The response also always includes a `bands` array (the four score bands above) so
a UI can render "where does this incident sit" without hardcoding the thresholds
twice.

## Incident lifecycle (state machine)

```text
new ──► assigned ──► investigating ──► contained ──► resolved ──► closed
  │                       │                 │
  └───────────────────────┴──► escalated ───┘
```

- `new`: just created by a detection rule; nobody has touched it.
- `assigned` / `investigating`: set via `PATCH /api/incidents/{id}` (analyst-driven,
  free-form — the API does not enforce a strict order between these two).
- `escalated`: set automatically when a merged detection pushes the score ≥ 90, or
  manually via the `escalate_l2` / `escalate_manager` actions.
- `contained`: set whenever a direct containment action (`block_ip`,
  `quarantine_host`, `disable_user`) succeeds, **or** whenever a playbook finishes
  executing its steps. A contained incident is not necessarily "resolved" — it sits
  in a reviewer's queue (`L2` or `Manager`, per `escalation_level`) awaiting a
  verdict.
- `closed`: set by `confirm_block` (verdict: keep the containment, incident stays
  classified `malicious`/`critical`), `release_as_safe` / `release` /
  `mark_false_positive` (verdict: containment is undone — `blocklist`/`quarantines`
  rows for this incident are deactivated — and `classification` becomes
  `false_positive`).
- `resolved`: a valid status value in `IncidentUpdate` but not currently set by any
  code path other than a manual `PATCH` — reserved for a future "resolved but keep
  open for reporting" state distinct from `closed`.

`ACTIVE_STATUSES` in `detection.py` (`new, assigned, investigating, contained,
escalated`) is the set of statuses a fingerprint match will still merge into;
`resolved` and `closed` are terminal for correlation purposes.

## Playbooks: static vs. auto-generated

There are two kinds of rows in the `playbooks` table:

**Static templates** (`auto_generated=0`), seeded once by `database.py::PLAYBOOKS`:
`pb-brute-force` (T1110, min score 70), `pb-malware` (T1204.002, min score 70),
`pb-exfiltration` (T1048, min score 80). These exist mainly for the dashboard's
"playbook library" view and are never deleted by a demo reset.

**Auto-generated, incident-specific playbooks** (`auto_generated=1`,
`id = "auto-inc-<incident_id>"`), written by `_write_auto_playbook()` every time an
incident is created or updated. The step list comes from a per-technique lookup
table in `_playbook_steps()`:

| Technique | Steps |
| --- | --- |
| T1110 | enrich_ip, preserve_evidence, block_ip, review_authentication_history, reset_credentials |
| T1078 | enrich_ip, preserve_evidence, block_ip, revoke_session, reset_credentials, review_account_activity |
| T1059.001 | preserve_evidence, quarantine_host, collect_process_tree, capture_powershell_history, scan_endpoint |
| T1204.002 | preserve_evidence, quarantine_host, disable_user, collect_malware_sample, scan_endpoint |
| T1046 | enrich_ip, preserve_evidence, block_ip, review_firewall_activity, search_related_hosts |
| T1048 | preserve_evidence, quarantine_host, review_proxy_activity, identify_transferred_data, notify_data_owner |
| T1486 | preserve_evidence, quarantine_host, disable_user, isolate_shared_drives, activate_recovery_plan |
| *(anything else)* | preserve_evidence, collect_related_events, enrich_indicators |

...followed by a review step (`manager_review` if the incident is `critical`, else
`l2_review`), then `analyst_verdict`, then `generate_report`. `min_score` for the
generated playbook is 90 for `critical`, 70 for `high`, else 40. `ensure_incident_
playbooks()` (run once at startup) backfills a generated playbook for any incident
that predates this feature or was created while the app was down.

**Executing a playbook** (`POST /api/playbooks/{id}/execute`) walks `steps_json` in
order. Steps named `block_ip` / `quarantine_host` / `disable_user` resolve their
target from the incident (`source_ip` / `hostname` / `username` respectively) and
call `_record_action()` (the same helper direct actions use) — if the incident
doesn't have that field populated, the step is recorded as `"skipped: no <ip/host/
user>"` rather than failing the whole run. Any other step name is recorded as a
no-target "completed" action (these are mostly documentation/process steps like
`preserve_evidence` or `generate_report` that don't have a real system to call in
this simulation). After all steps run, the incident is set to `contained` with
`escalation_level` = `Manager` if `notify_manager` was among the steps, else `L2`.

## Role-based access control

There is no authentication in this system (see
[Security model](#security-model-and-known-limitations)) — "role" is a **claim**
the client sends with each request (`ActionRequest.role` / `PlaybookRun.role`,
optionally paired with an `actor` display name), resolved server-side by
`_effective_role()` in `main.py`:

```text
if declared_role in {"L1", "L2", "Manager"}: use it
elif "manager" appears (case-insensitive) in the actor string: "Manager"
elif "l2" appears in the actor string: "L2"
else: "L1"
```

The **enforcement itself is real** — it is the *identity* that is unauthenticated,
not the permission check. Given whatever role the request claims, `main.py` applies
these rules in `execute_action()` and `run_playbook()`:

| Rule | Where enforced |
| --- | --- |
| Containment (`block_ip`, `quarantine_host`, `disable_user`) requires incident `score ≥ 70` | `execute_action()`, first check |
| L1 cannot perform any containment or verdict action (`block_ip`, `quarantine_host`, `disable_user`, `confirm_block`, `release_as_safe`, `release`) | `execute_action()` |
| A `critical`-severity incident's verdict (`confirm_block` / `release_as_safe`) requires the `Manager` role | `execute_action()` |
| L1 cannot execute any playbook | `run_playbook()` |
| A `critical`-severity incident's playbook requires the `Manager` role | `run_playbook()` |
| A playbook flagged `requires_approval=1` needs `PlaybookRun.approved == true` | `run_playbook()` |
| An auto-generated playbook bound to one incident (`playbook.incident_id` set) can only be run against that incident | `run_playbook()` |
| The incident's `score` must be ≥ the playbook's `min_score` | `run_playbook()` |

`escalate_l2` and `escalate_manager` are **not** role-gated — any role, including
L1, can escalate. This matches the SOC model described in
`docs/PROJECT_REPORT.md`: L1's job is to triage and hand off, not to approve
containment.

The frontend additionally hides/disables controls the current demo identity isn't
allowed to use (see `incidentVisibleForRole()`, `activeIncidentsForRole()`, and the
`executionDenied` checks in `app.js`), but this is a UX convenience only — every
rule above is re-checked server-side regardless of what the UI shows.

## Full API reference

All endpoints are prefixed `/api` except `GET /` (serves the SPA shell) and
`GET /docs` / `/openapi.json` (FastAPI's built-in interactive docs, generated from
the Pydantic models automatically). Static assets are served at `/static/*`.

### System

| Method & path | Description |
| --- | --- |
| `GET /api/health` | `{"status": "healthy", "service": "SentinelFlow SOC", "time": <utc iso>}` |
| `GET /api/soc/users` | The 3 fixed demo identities (`SOC_USERS` in `main.py`) — id, name, role, title, initials |
| `GET /api/dashboard` | Metrics (event/open-incident/critical/contained counts), the 8 most recently updated incidents, a severity histogram, an event-source histogram, top 6 MITRE tactics by incident count, the 6 most recent actions, and an hourly event count for the last 24h |
| `GET /api/evaluation` | Spawns `evaluation/measure_accuracy.py --json` as a subprocess (45s timeout) against a temporary DB and returns its JSON report |
| `GET /api/notifications?limit=` | Synthesizes a unified, timestamp-sorted feed of incident-state notifications and recent-action notifications (there is no persisted `notifications` table — this is computed on every call) |

### Events

| Method & path | Description |
| --- | --- |
| `POST /api/events` | Ingest one `EventInput`. Returns `{"event_id", "event_uuid", "duplicate", "incidents": [...]}` |
| `POST /api/events/batch` | Ingest up to 1,000 events in one array. Returns `{"accepted", "incidents", "results": [...]}` |
| `GET /api/events?limit=&source=&event_type=` | List raw events (max 500), most recent first; `details` is unpacked from `raw_json` |

### Incidents

| Method & path | Description |
| --- | --- |
| `GET /api/incidents?status=&severity=&limit=` | List incidents, ordered by `score DESC, updated_at DESC` |
| `GET /api/incidents/{id}` | Full case detail: incident row, linked events (with unpacked `details`), actions, audit entries scoped to this incident, the matching MITRE technique row, and `risk_explanation` |
| `PATCH /api/incidents/{id}` | Update `status`/`assigned_to`/`classification`; requires `actor` (default `"L1 Analyst"`); logs `incident_updated` with a diff of changed fields plus an optional `note` |
| `POST /api/incidents/{id}/comments` | Records an `analyst_comment` audit entry (comments are **not** a separate persisted table — they only exist as audit-log entries) |
| `POST /api/incidents/{id}/actions` | Execute a direct response/verdict action — see [RBAC](#role-based-access-control) for the gating rules and the state-machine section for what each `action` value does to `status`/`classification` |

`ActionRequest.action` accepted values: `block_ip`, `quarantine_host`,
`disable_user`, `escalate_l2`, `escalate_manager`, `confirm_block`,
`release_as_safe`, `mark_false_positive`, `release`.

### Response state

| Method & path | Description |
| --- | --- |
| `GET /api/response-state` | Currently active `blocklist` and `quarantines` rows |

### Playbooks

| Method & path | Description |
| --- | --- |
| `GET /api/playbooks` | All `enabled=1` playbooks (auto-generated first, then templates), with `steps_json` unpacked into `steps` |
| `POST /api/playbooks/{id}/execute` | Run a playbook against `PlaybookRun.incident_id` — see gating rules above |

### MITRE ATT&CK

| Method & path | Description |
| --- | --- |
| `GET /api/mitre?search=&limit=` | List/search the local technique cache (`technique_id`, `name`, or `tactic` substring match) |
| `POST /api/mitre/sync` | Attempt a live sync — see [MITRE synchronization](#mitre-attck-synchronization) |

### Threat intelligence

| Method & path | Description |
| --- | --- |
| `GET /api/threat-intel/{indicator}?refresh=` | Returns a cached `threat_intel` row if present (unless `refresh=true`), otherwise calls the live AbuseIPDB API (requires `ABUSEIPDB_API_KEY`) and caches the result |

### Connectors

| Method & path | Description |
| --- | --- |
| `GET /api/connectors` | List configured connectors |
| `POST /api/connectors` | Create one (`url` must start with `http://` or `https://`) |
| `POST /api/connectors/{id}/sync` | Fetch the connector's URL (20s timeout), parse either a bare JSON array or `{"events": [...]}`, ingest up to 1,000 items through the normal `ingest_event()` path, and record `last_sync`/`last_status` |

### Audit

| Method & path | Description |
| --- | --- |
| `GET /api/audit?limit=` | Most recent `audit_log` entries, most recent first |

### Demo / testing utilities

| Method & path | Description |
| --- | --- |
| `POST /api/demo/reset` | Deletes all generated playbooks and clears `incident_events`, `actions`, `blocklist`, `quarantines`, `audit_log`, `incidents`, `events`, `threat_intel`; then re-runs `_seed_demo()`. Static playbook templates and the MITRE catalog survive a reset. |
| `POST /api/demo/events?count=20-100` | Generates a rotating-scenario batch (see [demo generator](#demo-data-generator)), ingests it through the real pipeline, then auto-contains any resulting suspicious/malicious/critical incidents via `_auto_respond_to_demo_batch()` |
| `GET /api/demo/connector-feed?count=20-100` | Returns the same kind of generated batch as raw JSON **without ingesting it** — this is the URL you'd point a `connectors` entry at to test the pull-connector flow end to end |

## MITRE ATT&CK synchronization

`POST /api/mitre/sync` calls `_download_mitre_objects()`, which:

1. **Tries the official TAXII 2.1 API** (`https://attack-taxii.mitre.org/api/v21`)
   first: fetches the collection list, finds the one whose title starts with
   "Enterprise", then paginates through `attack-pattern` objects in pages of 500
   (up to 10 pages / 5,000 objects, with a `RuntimeError` safety valve if that's
   exceeded), retrying each HTTP call up to 3 times with linear backoff
   (`_request_json_with_retries`).
2. **Falls back to the GitHub-hosted STIX bundle**
   (`raw.githubusercontent.com/mitre-attack/attack-stix-data/.../enterprise-attack.json`)
   if TAXII fails for any reason, with its own longer timeout and retry budget.
3. **If both fail**, `sync_mitre()` catches the exception, logs a
   `mitre_sync_fallback` audit entry (including the truncated error), and returns
   `{"status": "using_local_cache", ...}` — **synchronization failure never breaks
   detection**, since detection only needs `mitre_techniques` to exist, not to be
   fresh.

On success, objects are filtered to non-`revoked`, non-deprecated `attack-pattern`
entries, deduplicated by technique ID keeping the most-recently-`modified` version,
and **the entire `mitre_techniques` table is replaced** (`DELETE` then bulk
`INSERT ... ON CONFLICT DO UPDATE`) so that techniques MITRE has since revoked or
merged don't linger. An `mitre_synced` audit entry records the technique count and
which source (TAXII vs. GitHub) supplied the data.

## Threat intelligence (AbuseIPDB)

`GET /api/threat-intel/{indicator}` is the *only* code path that calls AbuseIPDB
live — detection rules only ever read the **cached** `threat_intel` table (or an
explicit `details.threat_confidence` on the event itself, which is how demo/test
data simulates enrichment without a real API key). Without `ABUSEIPDB_API_KEY` set,
the endpoint returns `503`. With it set, it calls
`https://api.abuseipdb.com/api/v2/check?ipAddress=<ip>&maxAgeInDays=90`, stores
`confidence` and `malicious` (confidence ≥ 75) in `threat_intel`, and returns them.
A subsequent detection against that same IP (via `_threat_confidence()`) will then
pick up the cached confidence and apply the intel bonus described in the detection
table above.

## Pull connectors

A connector is just a name + a URL the app will periodically (or on-demand, via the
UI's Sync button / `POST /api/connectors/{id}/sync`) fetch and treat as a batch of
events. The remote response must be either a bare JSON array of event-like objects
or `{"events": [...]}`. Each item gets `source` defaulted to the connector's
configured `source` if the item doesn't specify one, then goes through the exact
same `ingest_event()` function as `POST /api/events` — connectors get no special
detection treatment. Up to 1,000 items per sync; failures are caught individually
per-item (`rejected` count) so one malformed record doesn't abort the whole batch,
but a request-level failure (unreachable URL, non-JSON body, non-list/dict shape)
aborts the sync and returns `502`. `GET /api/demo/connector-feed` exists purely so
you can point a connector at your own running instance and exercise this whole path
without standing up a second service.

## Demo data generator

`_dynamic_demo_events()` in `main.py` is used by both `POST /api/demo/events`
(ingests) and `GET /api/demo/connector-feed` (returns raw, does not ingest). Given a
`batch_number` (derived from how many times that specific endpoint has been called
before, per its own audit-log action name), it picks one of four rotating attack
scenarios by `batch_number % 4`:

0. **Credential compromise** — 6 `login_failure` events over ~2 minutes from one
   external IP against one of the first 4 demo users, then a `login_success` with
   `mfa: bypassed`.
2. **Endpoint execution** — an encoded-PowerShell `process_start` followed by a
   `malware_detected` event on the same random internal host/user.
3. **Network discovery + exfiltration** — a `port_scan` from an external IP against
   the whole `10.20.0.0/24` range, then a large (`70–240MB`) `data_transfer` from an
   internal host to a different external IP.
4. **Ransomware impact** — one `mass_file_encryption` event with 900–4,200 files
   modified.

It then fills the remainder of `count` (20–100 total) with events randomly drawn
from **14 benign templates** (allowed firewall connections, DNS queries, web
requests, successful MFA VPN logins, ordinary process starts, cloud file reads,
received email, EDR heartbeats, IAM role assumptions, DHCP leases, MFA successes,
DB queries, small HTTPS transfers, signed Windows service starts) across a fixed
pool of 7 users, 5 department-prefixed hostnames, and internal/external IP ranges
(`10.20.x.x` internal, `198.51.100.x`/`203.0.113.x` external — both TEST-NET ranges
reserved by RFC 5737, chosen specifically so demo data can never resemble a real
routable address). All events in a batch are timestamped within the last ~5 minutes
and sorted chronologically before being returned/ingested.

`POST /api/demo/events` additionally runs `_auto_respond_to_demo_batch()` after
ingestion: for every incident produced by the batch that is `suspicious`,
`malicious`, or `critical`, it picks a containment target (source IP for
credential/discovery techniques `T1110`/`T1078`/`T1046`, otherwise the hostname,
otherwise the source IP) and calls the same `_record_action()` used by manual
containment, tagging the reason as automatic. The incident is set to `contained`
and queued for `L2` (or `Manager`, if `critical`) review — this is what populates
the "confirm block or release" queue you see after generating demo events.

## Frontend (static SOC console)

`app/static/` is a dependency-free, no-build-step single-page app:

- **`index.html`** — the shell: a left nav (Overview, Incidents, Event stream,
  Playbooks, MITRE ATT&CK, Response state, Connectors, Audit history), a top bar
  with the account switcher and notification bell, and a `#content` mount point.
- **`app.js`** (~1,700 lines) — everything else. Client-side hash routing
  (`navigate(view)` sets `location.hash` and calls a `render<View>()` function);
  `api(path, options)` is a thin `fetch()` wrapper that JSON-encodes bodies and
  throws on non-2xx; each `render*()` function fetches from the relevant endpoint(s)
  and re-renders `#content` as a template string. Notable pieces:
  - `renderAccountSwitcher()` / `loadSocUsers()` — the L1/L2/Manager identity
    switcher, persisted in memory only (reset on page reload).
  - `incidentVisibleForRole()`, `activeIncidentsForRole()`, `roleQueueBanner()` —
    client-side mirrors of the server's RBAC rules, purely for UX (see the RBAC
    section's caveat that the server re-checks everything).
  - `refreshIncidentBadge()` / `refreshNotificationBadge()` — periodic unread
    counters.
  - `playbookFlowSvg()` / `openPlaybookDiagram()` — generates an inline SVG diagram
    of a playbook's steps on demand (there's no charting library — it's hand-built
    SVG with `svgTextLines()` as a text-wrapping helper).
  - `incidentAction()` — posts to `/api/incidents/{id}/actions` and re-renders.
- **`styles.css`** (~32KB) — a hand-written enterprise-dashboard theme (no CSS
  framework).

There is no frontend build tooling (no npm, no bundler) — the three static files
are served as-is by FastAPI's `StaticFiles` mount at `/static`, and `index.html` is
served directly at `/`.

## Audit logging conventions

Every mutating operation calls `audit(conn, actor, action, entity_type, entity_id,
details=None)` (`database.py`) **inside the same connection/transaction** as the
mutation it's describing, so a rollback on error also rolls back the audit entry —
the audit log cannot silently drift from the data it describes. Conventions used
throughout the codebase (useful if you're adding a new mutation and want to match
existing style):

- `actor` is a display string, not a foreign key — sometimes a system-component
  name (`"Detection Engine"`, `"Playbook Writer"`, `"Automated Response Engine"`,
  `"Connector Test Feed"`, `"System Administrator"`), sometimes an analyst-supplied
  name/role from a request body.
- `action` names are `snake_case`, past-tense-ish verbs:
  `event_ingested`, `incident_created`, `incident_correlated`, `incident_updated`,
  `analyst_comment`, `<action_type>` (for direct response actions — the action name
  *is* the audit action, e.g. `block_ip`), `playbook_auto_written`,
  `playbook_executed`, `connector_created`, `connector_synced`, `mitre_synced`,
  `mitre_sync_fallback`, `indicator_enriched`, `demo_seeded`,
  `dynamic_demo_generated`, `demo_connector_feed_served`.
- `entity_type`/`entity_id` identify what the action was about (`"incident"` /
  `<id>`, `"event"` / `<id>`, `"connector"` / `<id>`, `"integration"` / `"mitre"`,
  `"indicator"` / `<ip>`, `"system"` / `"demo"`, `"event_batch"` / `<batch_id>`).
- `details` is arbitrary JSON — whatever context is useful to reconstruct the
  decision later (e.g. for `incident_updated`: `{"changes": {...}, "note": ...}`;
  for a response action: `{"target", "reason", "mode": "simulated"}`).

## Testing and the accuracy benchmark

`tests/test_soc.py` (15 tests, using `fastapi.testclient.TestClient` against a
`tmp_path`-isolated SQLite file with `SOC_AUTO_SEED=false`) covers: health/empty
metrics, brute-force → critical correlation (including the exact risk-explanation
formula string), containment rejection below score 70, approved playbook execution
and its resulting simulated controls, event idempotency, the dynamic demo
generator's uniqueness/rotation, manager confirm/release verdicts on
auto-contained incidents, auto-playbook generation/linking/approval gating, demo
reset preserving templates while removing generated playbooks, per-role permission
enforcement, MITRE sync (mocked TAXII success and mocked failure → local-cache
fallback), the notification feed, and the connector test-feed endpoint.

`evaluation/benchmark.csv` + `evaluation/measure_accuracy.py` are a separate,
**labeled** correctness check: each row is a known attack-or-benign event sequence
with an expected outcome; the script feeds it through the real `ingest_event()`
pipeline in a temporary database and reports accuracy, precision, recall, F1,
false-positive rate, per-risk-band accuracy, and a confusion matrix — both as a
human-readable report (`python evaluation/measure_accuracy.py`) and as JSON
(`--json`, which is exactly what `GET /api/evaluation` shells out to).

## Packaging, configuration, and deployment

| File | Purpose |
| --- | --- |
| `Dockerfile` | `python:3.13-slim` base, installs `requirements.txt`, copies `app/`, creates `/app/data`, runs `uvicorn app.main:app --host 0.0.0.0 --port 8000` |
| `compose.yaml` | One service, bind port 8000, named volume `sentinelflow-data` mounted at `/app/data`, passes through `ABUSEIPDB_API_KEY` from the host environment (or an adjacent `.env` file) |
| `run.ps1` | Windows convenience script: creates/activates a venv, installs requirements, launches uvicorn |
| `requirements.txt` | `fastapi`, `uvicorn[standard]`, `pydantic`, `httpx`, `pytest` — version-pinned with `>=,<` ranges, no lockfile |

Configuration is entirely via environment variables — see the table in the main
README. There is no config file format (no YAML/TOML settings file); everything
not covered by an env var is a constant in `main.py`/`database.py`/`detection.py`.

## Security model and known limitations

This section exists so nobody — human or AI — mistakes this project for something
it isn't:

- **There is no authentication.** The "SOC L1/L2/Manager" identities are a
  client-side dropdown (`SOC_USERS` is just three static display records) — any
  caller of the API can claim any `role`/`actor` value on any request. The RBAC
  *rules* (score thresholds, who can approve what) are genuinely enforced
  server-side, but the *identity* behind a role claim is not verified. Do not
  expose this instance to untrusted networks and treat it as multi-tenant-safe.
- **CORS is hardcoded** to `http://localhost:8000` and `http://127.0.0.1:8000` in
  `main.py` — fine for local/demo use, would need tightening (or an allowlist) for
  any other deployment.
- **No TLS, no rate limiting, no request auth on ingestion endpoints** — anyone who
  can reach `POST /api/events` can create incidents.
- **All response actions are simulated.** `blocklist`/`quarantines` are database
  rows, not calls to a real firewall/EDR/IdP. There is no adapter layer for real
  controls in this codebase.
- **SQLite, single-writer.** `PRAGMA journal_mode = WAL` is set for better
  read/write concurrency, but this is not designed for high-throughput or
  horizontally-scaled ingestion.
- **`POST /api/mitre/sync` and connector syncs make outbound HTTP calls to
  URLs that are effectively caller-influenced** (connector URLs are entirely
  user-supplied) — there is no URL allowlist or SSRF protection. `docs/
  PROJECT_REPORT.md`'s "Future improvements" section calls this out explicitly as
  a production requirement.
- **Comments are not first-class data** — `POST /api/incidents/{id}/comments` only
  ever writes an `audit_log` row; there is no dedicated `comments` table, so
  comments cannot be edited or deleted independently of the audit trail.

A fuller discussion of what a production build-out would need (SSO/MFA, enforced
server-side auth, message queues, real adapters, signed audit storage, etc.) is in
`docs/PROJECT_REPORT.md`.

## File-by-file map

```text
app/__init__.py       Empty package marker.
app/main.py           FastAPI app, routing, RBAC checks, demo-data generator,
                       MITRE/AbuseIPDB integration calls, connector sync. The
                       "controller layer" — thin on business logic beyond RBAC
                       and simulated-action bookkeeping (_record_action,
                       _auto_respond_to_demo_batch).
app/detection.py      The actual brain: ingest_event() (7 detection rules),
                       _upsert_incident() (fingerprint merge/create), _severity()
                       (scoring bands), explain_incident_risk() (re-derived
                       human explanation), playbook auto-generation
                       (_playbook_steps, _write_auto_playbook,
                       ensure_incident_playbooks).
app/database.py       Schema DDL, seed data (7 built-in MITRE techniques, 3
                       static playbooks), connect()/init_db()/audit()/rows()
                       helpers. No ORM — plain sqlite3 with Row factory.
app/schemas.py        Every Pydantic request model: EventInput, IncidentUpdate,
                       ActionRequest, PlaybookRun, ConnectorInput, CommentInput.
                       This is also the source of truth for every literal enum
                       (e.g. valid `action` values, valid `status` values).
app/static/index.html Page shell + nav.
app/static/app.js     The entire SPA behavior (routing, rendering, API calls).
app/static/styles.css Hand-written theme.
tests/test_soc.py     15 end-to-end API tests, TestClient-based.
evaluation/benchmark.csv       Labeled attack/benign test cases.
evaluation/measure_accuracy.py Runs benchmark.csv through the real pipeline;
                                also backs GET /api/evaluation.
docs/PROJECT_REPORT.md         Academic-style writeup: problem statement,
                                architecture rationale, risk model, SOC roles,
                                automation safeguards, ethics, future work.
docs/build_presentation.py     Generates the .pptx slide deck programmatically.
docs/SentinelFlow_SOC_Workflow_Presentation.pptx/.pdf   The generated deck.
docs/uitlogo.png                University/branding asset used in the deck.
Dockerfile, compose.yaml, run.ps1   Packaging/launch.
requirements.txt               Runtime + test dependencies.
```

## Notes for anyone (or any AI) modifying this code

- **Adding a new detection rule**: add an `if` block in `ingest_event()`
  (`detection.py`) that (a) checks `not _is_authorized_activity(details)`, (b)
  computes a score, (c) calls `_upsert_incident()` with a fingerprint that
  identifies the *entity*, not the event. Then add a matching branch to
  `explain_incident_risk()` so the new incident type gets a real explanation
  instead of the generic fallback, and add a row to `_playbook_steps()`'s
  `technique_steps` dict so it gets a sensible auto-generated playbook instead of
  the generic 3-step fallback. Also add the technique to `BUILTIN_TECHNIQUES` in
  `database.py` if it isn't already one of the 7 built-ins (otherwise
  `incident_detail`'s `technique` field will be `null` until a live MITRE sync
  happens to include it).
- **Fingerprints are the merge key — get them right.** Two rules that should be
  able to merge into one evolving incident (like the brute-force/valid-account
  pair) must produce byte-identical fingerprint strings. Two rules that should
  *never* merge must never produce the same fingerprint by coincidence.
- **Scores only increase within an incident's active lifetime** (`max(new,
  existing)` in `_upsert_incident`) — if you need a rule that can *lower* an
  incident's score (e.g. a "this looks more benign now" signal), that's new
  behavior, not supported by the current merge logic.
- **`_record_action()` is the single place** simulated containment writes to
  `blocklist`/`quarantines`/`actions`/`audit_log`. Both direct actions
  (`execute_action`) and playbook steps (`run_playbook`) call it — keep it that
  way rather than duplicating the write logic.
- **RBAC checks are duplicated conceptually between `execute_action()` and
  `run_playbook()`** (score thresholds, L1 restrictions, critical-requires-manager)
  because they gate two different action surfaces with slightly different rules
  (e.g. playbooks also check `min_score` and `requires_approval`, which direct
  actions don't). If you change one, check whether the other needs the equivalent
  change.
- **`POST /api/demo/reset` is destructive by design** — it wipes `events`,
  `incidents`, and everything downstream of them, but intentionally preserves the
  3 static playbook templates and the entire `mitre_techniques` cache (a MITRE
  sync is slow/network-dependent; there's no reason to lose it on every reset).
  Any new "seed" or "template" table you add should be added to the preserved set
  explicitly, or it will be wiped by `reset_demo()`'s table-clear loop.
- **The frontend has no build step and no framework** — new UI should be added as
  more template-string-returning functions in `app.js` plus CSS in `styles.css`,
  following the existing `render<View>()` pattern, not by introducing a bundler or
  framework dependency.
- **Everything in `_dynamic_demo_events()` uses TEST-NET address ranges**
  (`10.20.0.0/16` internal per RFC 1918, `198.51.100.0/24` and `203.0.113.0/24`
  external per RFC 5737) — keep any new synthetic data in these ranges so demo
  output can never be mistaken for a real routable address.
