# Runbook 03 — Break-Glass Override, Kill Switch & Policy Rollback

**Applies to:** Lesson 8, Lesson 9A, Lesson 9B, Lesson 9C  
**Goal:** Safely halt or roll back bad containment policies during an incident while preserving a tamper-evident SHA-256 audit chain.

---

## 1. Immediate Global Kill Switch (`CONTAIN_KILL_SWITCH=1`)

Use only when automated containment is suspected of degrading production traffic:

- **Local 9A Compose:**
  ```bash
  CONTAIN_KILL_SWITCH=1 docker compose -f deployment/docker-compose.yml up -d control-plane pep-1 pep-2
  ```
- **Google Cloud Run (9B/9C):**
  ```bash
  gcloud run services update vela-control-plane \
      --region=us-central1 \
      --update-env-vars=CONTAIN_KILL_SWITCH=1
  ```
- **Effect:** `control-plane` skips new automated enforcement (logging `kill_switch_bypass` via `append_audit_log`) and approvals. Gateways keep checking scopes and cached revocations. Explicit rollback and expiry continue.
- **Mandatory Follow-Up:** Clear `CONTAIN_KILL_SWITCH=0` once the offending policy is rolled back.

---

## 2. Targeted Action Rollback (Preferred Over Global Kill Switch)

Roll back a single `action_id` without disabling containment globally:

```bash
curl --cacert deployment/certs/ca.crt --cert deployment/certs/operator.crt --key deployment/certs/operator.key -fsS -X POST "https://127.0.0.1:8080/containment/actions/${ACTION_ID:?Set ACTION_ID}/rollback" \
    -H "Content-Type: application/json" \
    -d '{}'
```

`control-plane` marks the action `rolled_back`, recomputes the restrictions from every remaining action, logs `containment_rolled_back` via `append_audit_log(...)`, and broadcasts `NOTIFY caep_revocations` to all PEP replicas.

---

## 3. Time-Bounded Signed Break-Glass Override

For high-sensitivity overrides (Lesson 9C), sign a short-lived break-glass ticket (`ttl_seconds <= 900`) with either a dedicated incident commander key or Cloud KMS (`vela-break-glass-es256`):

```bash
# Google Cloud KMS asymmetricSign example (EC_SIGN_P256_SHA256)
gcloud kms asymmetric-sign \
    --location=us-central1 \
    --keyring=vela-containment-ring \
    --key=vela-break-glass-es256 \
    --version=1 \
    --digest-algorithm=sha256 \
    --input-file=break_glass_request.json \
    --signature-file=break_glass_request.sig
```

This signing exercise is independent of the control-plane API. The API does not process KMS tickets. Review the authenticated rollback event in the audit log.

---

## 4. Cloud Run Revision Rollback (9B/9C)

If a bad container image or policy config was deployed to Cloud Run, shift 100% of traffic back to the last known-good revision instantly:

```bash
gcloud run services update-traffic vela-pep-gateway \
    --region=us-central1 \
    --to-revisions="${KNOWN_GOOD_REVISION:?Set KNOWN_GOOD_REVISION}=100"
```

Confirm `svc-billing`'s active revision ID was never disturbed during the incident.

---

## 5. Post-Incident Audit Chain Verification (`auditor_ro`)

Verify that the SHA-256 hash chain in `audit_log` remained intact across the entire incident using the read-only `auditor_ro` role:

```sql
-- Connect as auditor_ro (SELECT-only on audit_log)
SELECT seq, ts, actor, event_type, subject_id, left(prev_hash, 12) AS prev, left(entry_hash, 12) AS hash
FROM audit_log
ORDER BY seq DESC
LIMIT 20;
```

Confirm every row's `prev_hash` matches the preceding row's `entry_hash` and that `auditor_ro`, `pep_reader`, and `engine_writer` still receive `permission denied` on direct `INSERT`/`UPDATE`/`DELETE`/`TRUNCATE` against `audit_log`.
