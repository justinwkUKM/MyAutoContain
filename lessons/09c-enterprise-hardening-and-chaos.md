# 9C. Enterprise Hardening, Zero-Downtime Onboarding, Chaos & Break-Glass Drills

Advanced · Enterprise Deployment Track · Local HA Compose or GCP · [MyAutoContain learning project](../README.md)

**Goal** — Rehearse the four operational drills that separate a demo from a production containment platform: zero-downtime onboarding, a live database-partition chaos drill proving the 4-Row Fail-Mode Matrix, a cryptographically signed time-bounded break-glass override with trace correlation, and an instant bad-policy rollback.

---

## Before you start · The big picture

Building a containment engine that works on a sunny Tuesday is the easy half. Production security engineering is about what happens on a stormy Friday night when:
1. A new service team asks to onboard without breaking checkout.
2. The PostgreSQL database drops off the network for 45 seconds.
3. An on-call commander needs a 15-minute emergency override—and auditors demand cryptographic proof of who signed it and when it expired.
4. Someone pushes a bad containment policy and needs to roll back in seconds.

Think of this lesson as the **fire drill** for Vela Fulfillment. Every drill below works on **Local HA Compose (Lesson 9A)** with zero cloud billing, and includes the matching **GCP production commands** (including a Solo-Account Fallback if your GCP account has no Organization node).

```mermaid
flowchart TD
    D1["1. Zero-Downtime Onboarding (1_observe -> Rung 2 -> Enforce)"] --> D2["2. Live DB-Partition Chaos Drill (4-Row Fail-Mode Matrix)"]
    D2 --> D3["3. Signed Time-Bounded Break-Glass + OTel Trace Correlation"]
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

**Run (Local 9A onboarding check):**

```bash
# 1. Start in observe-only mode for a new workload lineage
curl -fsS -X POST http://127.0.0.1:8080/contain \
  -H 'Content-Type: application/json' \
  -d '{"incident_id":"onboard-01","target_type":"lineage","target_id":"jti-onboard-demo","rung":"1_observe","budget_lane":"zone:orders","ttl_seconds":120}' \
  | python3 -m json.tool
```

**Check:** Confirm benign traffic experiences **`0%` disruption** during `1_observe`, and every observed edge appears in `access_events` with `decision='allow_observe'`.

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
# Pause Postgres to simulate a hard network partition (>30s)
docker compose -f deployment/docker-compose.yml pause postgres
sleep 32

# Probe 1: token-issuer /token/exchange MUST fail closed (503/403)
curl -s -o /dev/null -w "token-issuer during outage: %{http_code}\n" \
  -X POST http://127.0.0.1:8083/token/exchange \
  -H 'Content-Type: application/json' \
  -d '{"subject_token":"dummy","requested_scopes":["orders:read"]}'

# Probe 2: pep-1 and pep-2 /readyz reflect degraded DB state while preserving cached revocations
curl -s -o /dev/null -w "pep-1 /readyz during outage: %{http_code}\n" http://127.0.0.1:8081/readyz
curl -s -o /dev/null -w "pep-2 /readyz during outage: %{http_code}\n" http://127.0.0.1:8082/readyz

# Restore Postgres and confirm automatic recovery
docker compose -f deployment/docker-compose.yml unpause postgres
sleep 3
curl -s -o /dev/null -w "pep-1 /readyz after recovery: %{http_code}\n" http://127.0.0.1:8081/readyz
```

**Check:**
- `token-issuer` fails closed while Postgres is paused.
- Cached revocations remain enforced across both `pep-1` and `pep-2`.
- `svc-billing` baseline traffic stays alive (`critical_tier=true` fail-degraded), while novel edges and `vault` writes fail closed.
- Unpausing Postgres restores `200` on `/readyz` automatically.

---

## Step 3 · Drill 3 — Signed, time-bounded break-glass override + OTel trace correlation

Sometimes an incident commander genuinely needs to override an automated block or flip `CONTAIN_KILL_SWITCH=1`. An unsigned "just SSH in and disable it" procedure is an audit nightmare. Instead, require a **cryptographically signed, time-bounded break-glass ticket** (local OpenSSL P-256 or GCP Cloud KMS `EC_SIGN_P256_SHA256`) correlated with an **OpenTelemetry (`trace_id`)** header (`root_jti → containment_action → audit_seq`).

**Run (Local OpenSSL ECDSA break-glass ticket + trace correlation):**

```bash
mkdir -p practice/lesson-09c

# 1. Generate an ephemeral commander signing key (or use Cloud KMS in GCP)
openssl ecparam -name prime256v1 -genkey -noout -out practice/lesson-09c/commander.key
openssl ec -in practice/lesson-09c/commander.key -pubout -out practice/lesson-09c/commander.pub

# 2. Create a time-bounded break-glass payload with an OTel trace_id
cat <<'JSON' > practice/lesson-09c/break-glass.json
{"commander":"oncall-lead","reason":"emergency-billing-window","ttl_seconds":300,"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"}
JSON

# 3. Sign and verify the payload
openssl dgst -sha256 -sign practice/lesson-09c/commander.key \
  -out practice/lesson-09c/break-glass.sig practice/lesson-09c/break-glass.json
openssl dgst -sha256 -verify practice/lesson-09c/commander.pub \
  -signature practice/lesson-09c/break-glass.sig practice/lesson-09c/break-glass.json
```

**Check:** Expect `Verified OK`. Every break-glass override and `CONTAIN_KILL_SWITCH` toggle is recorded via `append_audit_log(...)` carrying the same `trace_id`, letting you trace `root_jti → containment_action → audit_seq` in OpenTelemetry / Cloud Trace, and auto-expires after `ttl_seconds`.

---

## Step 4 · Drill 4 — Bad-policy & Cloud Run revision rollback rehearsal

Follow [`deployment/runbooks/03-break-glass-rollback.md`](../deployment/runbooks/03-break-glass-rollback.md) to rehearse rolling back a misconfigured containment rule (or a broken `pep-gateway` Cloud Run revision) in under 30 seconds:

- **Local 9A (bad-policy rollback):** Roll back an active containment action by ID so `control-plane` sets `status='rolled_back'`, restores `token_lineages`, emits `NOTIFY caep_revocations`, and writes an immutable entry via `append_audit_log(...)`.
- **GCP Cloud Run (instant revision rollback):**

```bash
# Route 100% traffic back to the last known-good pep-gateway revision in seconds
gcloud run services update-traffic pep-gateway \
  --region="$REGION" \
  --to-revisions="pep-gateway-00001-known-good=100"
```

---

## Step 5 · Mini-project: complete your enterprise readiness drill dossier

Record all four drill results in `practice/lesson-09c/enterprise-readiness-drill.json`:

```bash
cat <<'JSON' > practice/lesson-09c/enterprise-readiness-drill.json
{
  "lesson": "09c",
  "onboarding_benign_disruption_rate": 0.0,
  "fail_mode_matrix_verified": {
    "token_issuer": "fail_closed",
    "vault": "fail_closed_write_admin_novel",
    "svc_billing": "fail_degraded_baseline_only",
    "svc_orders": "fail_closed_novel_fail_open_baseline_read"
  },
  "cached_revocations_preserved_during_outage": true,
  "break_glass_signature_verified": true,
  "otel_trace_correlated": "4bf92f3577b34da6a3ce929d0e0e4736",
  "audit_chain_intact": true,
  "rollback_rehearsed": true
}
JSON
```

**Pass criterion:**
- `0%` benign disruption during zero-downtime onboarding (`1_observe` → Rung 2 → enforce).
- Live `>30s` DB-partition chaos drill matches all 4 rows of the Fail-Mode Matrix and preserves cached revocations.
- Cryptographically signed break-glass override auto-expires/rolls back with an intact SHA-256 audit chain and correlated OTel/Cloud Trace ID.

> **Track complete!** You have finished the **Enterprise Deployment Track (`9A → 9B → 9C`)**. Head back to the [Course Map](../README.md) to review your progress or jump into the independent **Advanced Local Track (`Lessons 10–13`)** to defend against multi-worker slow drips, decoy floods, and polymorphic agentic decoys.

---

[← Lesson 9B · Independent Cloud Containment on GCP](09b-gcp-independent-containment.md) | [Course Map](../README.md)
