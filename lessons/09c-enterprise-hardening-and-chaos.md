# 9C. Enterprise Hardening, Zero-Downtime Onboarding, Chaos & Break-Glass Drills

Advanced · Enterprise Deployment Track · Local HA Compose or GCP · [MyAutoContain learning project](../README.md)

**Goal** — Rehearse the four operational drills that separate a demo from a production containment platform: zero-downtime onboarding, a live database-partition chaos drill proving the 4-Row Fail-Mode Matrix, an offline ECDSA break-glass ticket signing and verification drill, and an instant bad-policy rollback.

---

## Before you start · The big picture

Building a containment engine that works on a sunny Tuesday is the easy half. Production security engineering is about what happens on a stormy Friday night when:
1. A new service team asks to onboard without breaking checkout.
2. The PostgreSQL database drops off the network for 45 seconds.
3. An on-call commander needs a 15-minute emergency override—and auditors demand cryptographic proof of who signed the ticket and when it expires *(rehearsed here as an offline ECDSA signing & verification drill; live runtime ticket ingestion and OTel export are proposed extensions)*.
4. Someone pushes a bad containment policy and needs to roll back in seconds.

Think of this lesson as the **fire drill** for Vela Fulfillment. Every drill below works on **Local HA Compose (Lesson 9A)** with zero cloud billing, and includes the matching **GCP production commands** (including a Solo-Account Fallback if your GCP account has no Organization node).

```mermaid
flowchart TD
    D1["1. Zero-Downtime Onboarding (1_observe -> Rung 2 -> Enforce)"] --> D2["2. Live DB-Partition Chaos Drill (4-Row Fail-Mode Matrix)"]
    D2 --> D3["3. Offline ECDSA Break-Glass Ticket Signing & Verification Drill"]
    D3 --> D4["4. Bad-Policy & Revision Rollback Rehearsal"]
```

---

## What you need

- Either the **Lesson 9A Local HA Compose mesh** (`make up-9a`) **or** your **Lesson 9B GCP deployment**
- **OpenSSL CLI** (for local ECDSA break-glass signing) or **Cloud KMS** (`EC_SIGN_P256_SHA256`, Software protection level default)
- The three operational runbooks in [`deployment/runbooks/`](../deployment/runbooks/01-onboarding.md):
  - [`01-onboarding.md`](../deployment/runbooks/01-onboarding.md)
  - [`02-chaos-fail-modes.md`](../deployment/runbooks/02-chaos-fail-modes.md)
  - [`03-break-glass-rollback.md`](../deployment/runbooks/03-break-glass-rollback.md)

---

## Step 1 · Drill 1 — Zero-downtime workload onboarding

Never flip a brand-new workload straight into automated hard enforcement on Day 1. Follow the three-stage promotion ladder from [`deployment/runbooks/01-onboarding.md`](../deployment/runbooks/01-onboarding.md):

1. **Stage A (`1_observe`):** Record every `(identity_id, target_service, target_resource)` edge for 24–72 hours without blocking traffic. Confirm `0%` unexpected novel edges on normal operations and scheduled deploys.
2. **Stage B (`2_shed_scope`):** Enable narrow scope-shedding only on non-critical workloads while `svc-billing` (`critical_tier=true`) stays exempt from kill.
3. **Stage C (`enforce`):** Enable full bounded containment (`3_quarantine_lineage` with per-zone blast budgets).

The [local chaos test](../tests/mesh_chaos.py) creates a real lineage, submits `1_observe` with the operator identity and verifies that baseline reads still work. It then adds a quarantine for Step 2. Start a fresh Lesson 9A mesh with `make up-9a` before running the test.

<details>
<summary>GCP Mapping: VPC-SC Dry-Run → Enforce (with Solo-Account Fallback)</summary>

- **With a GCP Organization:** Create a **VPC Service Controls Dry-Run Perimeter** (`accesscontextmanager.googleapis.com`) covering `secretmanager.googleapis.com` and Cloud Run, inspect Dry-Run violation logs for `0` false positives, then promote Dry-Run → Enforced.
- **Solo-Account Fallback (no GCP Organization):** Combine **Cloud Run `--ingress=internal`**, **IAM Conditions** (time/resource-scoped `RESTRICT`), and **Project-Level IAM v2 Deny Policies** (always keeping `exceptionPrincipals` for your admin account and `svc-billing`).

</details>

---

## Step 2 · Drill 2 — Live HA & DB-partition chaos drill (4-Row Fail-Mode Matrix)

Now simulate a real **>30-second PostgreSQL outage** across both live `pep-1` and `pep-2` replicas and verify every single row of the **4-Row Fail-Mode Matrix** from [`deployment/runbooks/02-chaos-fail-modes.md`](../deployment/runbooks/02-chaos-fail-modes.md):

| Service | Tier | Required Outage Behavior (`>30s` DB Partition) |
| --- | --- | --- |
| `token-issuer` | Auth / Delegation | **Fail-closed** on `/token/exchange` (never mint child tokens when revocation state is unreadable). |
| `vault` | High-sensitivity | **Fail-closed** on write, admin, and novel edges. |
| `svc-billing` | `critical_tier=true` | **Fail-degraded**: baseline allowlisted edges for valid unexpired SVIDs only; block novel edges, scope escalations, and new exchanges; never global kill. |
| `svc-orders` | Standard | **Fail-closed** on novel edges; **fail-open** on baseline reads with degraded-mode telemetry logged. |

> **Outage Snapshot Invariant:** During the outage, `pep-1` and `pep-2` enforce from their last-known-good in-memory snapshot of **both** `baseline_targets` and active `revoked`/`quarantined` `root_jti`s—so a DB outage **never** un-revokes an already-quarantined attacker!

**Predict:** If you pause the `postgres` container for 35 seconds right after quarantining `staging-worker`, can `staging-worker` suddenly get back into `svc-orders`? Can `svc-billing` still serve its baseline traffic? *(No, `staging-worker` stays blocked by the cached revocation snapshot; yes, `svc-billing` continues serving baseline edges in fail-degraded mode.)*

**Run (Local 9A chaos drill):**

```bash
python3 tests/mesh_chaos.py
cat practice/lesson-09c/outage-results.json
```

This pauses the local Compose database for 32 seconds. The script resumes it in a cleanup block. If interrupted, run `docker compose -f deployment/docker-compose.yml unpause postgres`. Each gateway is checked for cached revocation, baseline reads and novel edges. A valid exchange must return 503 during the partition.

## Step 3 · Drill 3 — Offline ECDSA break-glass ticket signing & verification drill

Sometimes an incident commander genuinely needs to override an automated block or flip `CONTAIN_KILL_SWITCH=1`. An unsigned "just SSH in and disable it" procedure is an audit nightmare. In this **offline cryptographic drill**, you practice creating, signing, and verifying a time-bounded ECDSA P-256 break-glass ticket (local OpenSSL or GCP Cloud KMS `EC_SIGN_P256_SHA256`) that carries a `trace_id` field for audit records.

> **Scope note:** This step is an **offline signing and verification exercise only**. The lab runtime does **not** yet ingest break-glass tickets, enforce ticket expiry automatically, or export OpenTelemetry traces. For live changes in the Lesson 9A mesh, use the authenticated rollback endpoint and inspect the audit log.

**Run (Offline OpenSSL ECDSA break-glass ticket signing & verification):**

```bash
mkdir -p practice/lesson-09c

# 1. Generate an ephemeral commander signing key (or use Cloud KMS in GCP)
openssl ecparam -name prime256v1 -genkey -noout -out practice/lesson-09c/commander.key
openssl ec -in practice/lesson-09c/commander.key -pubout -out practice/lesson-09c/commander.pub

# 2. Create a time-bounded break-glass ticket payload (including an example trace_id field)
cat <<'JSON' > practice/lesson-09c/break-glass.json
{"commander":"oncall-lead","reason":"emergency-billing-window","ttl_seconds":300,"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"}
JSON

# 3. Sign and verify the payload offline
openssl dgst -sha256 -sign practice/lesson-09c/commander.key \
  -out practice/lesson-09c/break-glass.sig practice/lesson-09c/break-glass.json
openssl dgst -sha256 -verify practice/lesson-09c/commander.pub \
  -signature practice/lesson-09c/break-glass.sig practice/lesson-09c/break-glass.json
```

**Check:** Expect `Verified OK`. As noted above, this offline exercise verifies the ticket signature only—the lab does not ingest these tickets, enforce ticket expiry, or export OpenTelemetry traces. For live overrides, use authenticated rollback and inspect the audit log.

## Step 4 · Drill 4 — Bad-policy & Cloud Run revision rollback rehearsal

Follow [`deployment/runbooks/03-break-glass-rollback.md`](../deployment/runbooks/03-break-glass-rollback.md) to rehearse rolling back a misconfigured containment rule (or a broken `pep-gateway` Cloud Run revision) in under 30 seconds:

- **Local 9A (bad-policy rollback):** Roll back an active containment action by ID so `control-plane` sets `status='rolled_back'`, restores `token_lineages`, emits `NOTIFY caep_revocations`, and writes an immutable entry via `append_audit_log(...)`.
- **GCP Cloud Run (instant revision rollback):**

```bash
# Set KNOWN_GOOD_REVISION to a verified previous revision before this optional drill.
gcloud run services update-traffic vela-pep-gateway \
  --project="$GCP_PROJECT_ID" --region="$GCP_REGION" \
  --to-revisions="$KNOWN_GOOD_REVISION=100"
```

---

## Step 5 · Mini-project: complete your enterprise readiness drill dossier

Record the measured outage results, signature verification output and any rollback you actually performed. Mark skipped cloud drills as untested. Keep all private keys out of the dossier.

---

[← Lesson 9B · Independent Cloud Containment on GCP](09b-gcp-independent-containment.md) | [Course Map](../README.md)
