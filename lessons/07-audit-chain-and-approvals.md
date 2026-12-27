# 7. Tamper-Evident Audit Chain & Atomic Stale-Approval Binding

Advanced · Core Track · [MyAutoContain learning project](../README.md)

**Goal** — Use PostgreSQL's `SECURITY DEFINER` function `append_audit_log(...)` to write a concurrency-safe **SHA-256 hash chain**, prove that least-privilege runtime roles cannot alter or forge `audit_log` rows directly, detect tampering via offline chain verification, and implement **atomic stale-approval binding** on `state_hash`, `version`, and `approval_expires_at`.

---

## What you need

- Completed [Lesson 6](06-blast-budgets-and-breakers.md) with `myautocontain-db` running on `127.0.0.1:55432` and `deployment/init.sql` applied
- Python 3.12+ virtual environment activated (`source .venv/bin/activate`)

---

## Before you start · The big picture

Imagine Vela Fulfillment's **Tamper-Sealed Shift Logbook & Dual-Key Handover**:

1. **Tamper-Evident Shift Logbook (`audit_log`):** Only **security-state transitions** (revocations, containment actions, approvals, kill-switch toggles—never high-volume per-request traffic, which belongs in `access_events`) are written to `audit_log`. Every new entry links cryptographically to the previous row's `entry_hash` (`prev_hash`).
2. **No Direct Pencil Access (`SECURITY DEFINER`):** Runtime database roles (`pep_reader`, `engine_writer`, `auditor_ro`) have direct `INSERT`, `UPDATE`, `DELETE`, and `TRUNCATE` on `audit_log` **revoked**. They can only call `append_audit_log(actor, event_type, subject_id, payload)`, which acquires `pg_advisory_xact_lock(hashtext('myautocontain_audit_log'))` to prevent multi-replica hash-chain forks, computes `digest(..., 'sha256')` inside PostgreSQL, and appends atomically.
3. **Dual-Key Handover (Atomic Stale-Approval Binding):** Suppose an engineer reviews a `pending_approval` hard-kill request for `staging-worker` at `10:05`, steps away for coffee, and clicks "Approve" at `10:15`—after the badge state changed or the approval window expired. Binding the SQL `UPDATE` to **`state_hash`**, **`version`**, and **`approval_expires_at > now()`** ensures a stale click updates **`0` rows** and logs a rejection instead of applying yesterday's decision to today's state.

```mermaid
flowchart LR
    W["engine_writer / pep_reader"] -- "EXECUTE append_audit_log(...)" --> FN["SECURITY DEFINER\npg_advisory_xact_lock\nSHA-256(prev_hash | ts | payload)"]
    FN --> AL[("audit_log\n(direct writes REVOKED)")]
    AUD["auditor_ro\n(SELECT only)"] --> AL
    OP["Human Reviewer"] -- "UPDATE WHERE state_hash=$3\nAND version=$4 AND approval_expires_at > now()" --> CA[("containment_actions")]
```

---

## Step 1 · Append entries via `append_audit_log(...)` and verify direct writes fail

First, append two security-state transition entries using `engine_writer`, then prove that `engine_writer` is **denied** direct `INSERT` or `UPDATE` on `audit_log`:

```bash
docker exec -i myautocontain-db psql -U engine_writer -d myautocontain <<'SQL'
SELECT append_audit_log(
    'control-plane',
    'containment_proposed',
    'act-l7-demo-001',
    '{"rung":"4_hard_kill","root_jti":"jti-demo-root-001"}'::jsonb
) AS seq_1;

SELECT append_audit_log(
    'control-plane',
    'caep_revocation_sent',
    'jti-demo-root-001',
    '{"event_type":"token-claims-change","replicas":2}'::jsonb
) AS seq_2;
SQL

# Now prove direct UPDATE is blocked for engine_writer (expect ERROR: permission denied)
docker exec -i myautocontain-db psql -U engine_writer -d myautocontain -c \
  "UPDATE audit_log SET actor = 'forged' WHERE seq = 1;" || true
```

**Expected output:**
- Both `append_audit_log(...)` calls return sequential `BIGINT` sequence numbers (`seq_1`, `seq_2`).
- The direct `UPDATE` fails with **`ERROR: permission denied for table audit_log`**.

---

## Step 2 · Verify the SHA-256 chain as `auditor_ro`—and detect tampering

**Predict before running the verifier:**
1. If we verify every row's `prev_hash` and recompute `SHA-256(prev_hash|ts|actor|event_type|subject_id|payload)` using `auditor_ro`, should the intact chain pass?
2. If an attacker with superuser access modifies a single character in row `1`'s `payload` in memory (or in a test copy), how many rows break?

Run this Python verifier against `audit_log` (it verifies the live chain intact, then simulates tampering row 1 in memory to prove detection):

```bash
mkdir -p practice/lesson-07
python3 - <<'PY'
import hashlib, json
import psycopg

def verify_chain(rows: list[dict]) -> tuple[bool, list[str]]:
    errors = []
    expected_prev = "0" * 64
    for r in rows:
        if r["prev_hash"] != expected_prev:
            errors.append(f"seq={r['seq']}: prev_hash mismatch")
        canonical = f"{r['prev_hash']}|{r['ts_iso']}|{r['actor']}|{r['event_type']}|{r['subject_id']}|{r['payload_text']}"
        computed = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if computed != r["entry_hash"]:
            errors.append(f"seq={r['seq']}: entry_hash mismatch")
        expected_prev = r["entry_hash"]
    return len(errors) == 0, errors

conn = psycopg.connect("postgresql://auditor_ro:auditor_ro_local_dev@127.0.0.1:55432/myautocontain")
with conn, conn.cursor() as cur:
    cur.execute("""
        SELECT seq,
               to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS ts_iso,
               actor, event_type, subject_id, payload::text AS payload_text,
               prev_hash, entry_hash
        FROM audit_log
        ORDER BY seq ASC
    """)
    cols = [d.name for d in cur.description]
    rows = [dict(zip(cols, row)) for row in cur.fetchall()]

intact_ok, intact_errs = verify_chain(rows)

# Tamper test: mutate first row's actor in a copy
tampered = [dict(r) for r in rows]
if tampered:
    tampered[0]["actor"] = "tampered-actor"
tampered_ok, tampered_errs = verify_chain(tampered)

with open("practice/lesson-07/tamper-check.json","w") as f:
    json.dump({"detected":bool(rows) and intact_ok and not tampered_ok},f)
print(f"Intact chain valid   : {intact_ok} (rows={len(rows)}, errors={intact_errs})")
print(f"Tampered chain valid : {tampered_ok} (errors={tampered_errs})")
PY
```

**Expected output:**
- `Intact chain valid   : True`
- `Tampered chain valid : False (errors=['seq=1: entry_hash mismatch'])`

---

## Step 3 · Enforce atomic stale-approval binding in PostgreSQL

Now insert a `pending_approval` action and run **two** approval attempts inside locked transactions:
1. **Stale approval** (wrong `state_hash` or expired `approval_expires_at`): must update **`0` rows** and call `append_audit_log(...)` with `approval_rejected_stale`.
2. **Fresh approval** (exact `state_hash`, exact `version = 1`, and `approval_expires_at > now()`): updates **`1` row**, bumps `version` to `2`, and logs `approval_granted`.

Run this script and save the combined verification report to `practice/lesson-07/audit-verification.json`:

```bash
python3 - <<'PY'
import hashlib, json
import psycopg

conn = psycopg.connect("postgresql://engine_writer:engine_writer_local_dev@127.0.0.1:55432/myautocontain")

with conn:
    with conn.cursor() as cur:
        # Cleanly create/reset a demo pending_approval row
        cur.execute("""
            INSERT INTO containment_actions (
                action_id, incident_id, target_type, target_id, rung, mode,
                shed_scopes, budget_lane, reason_evidence, ttl_seconds, expires_at,
                state_hash, version, approval_expires_at, status
            ) VALUES (
                'act-l7-approval-001', 'inc-l7', 'lineage', 'jti-demo-root-001',
                '4_hard_kill', 'enforce', '{}', 'zone:staging',
                '{"reason":"repeated_pivot"}'::jsonb, 900, now() + interval '900 seconds',
                'sha256:live-state-v1', 1, now() + interval '5 minutes', 'pending_approval'
            )
            ON CONFLICT (action_id) DO UPDATE
            SET state_hash = 'sha256:live-state-v1',
                version = 1,
                approval_expires_at = now() + interval '5 minutes',
                status = 'pending_approval',
                approved_by = NULL
        """)

        def try_approve(approver: str, action_id: str, expected_state_hash: str, expected_version: int) -> int:
            cur.execute("""
                UPDATE containment_actions
                SET status = 'human_approved',
                    approved_by = %s,
                    version = version + 1
                WHERE action_id = %s
                  AND status = 'pending_approval'
                  AND state_hash = %s
                  AND version = %s
                  AND approval_expires_at > now()
            """, (approver, action_id, expected_state_hash, expected_version))
            updated = cur.rowcount
            if updated == 0:
                cur.execute(
                    "SELECT append_audit_log(%s, %s, %s, %s::jsonb)",
                    (approver, "approval_rejected_stale", action_id, json.dumps({"provided_state_hash": expected_state_hash, "provided_version": expected_version}))
                )
            else:
                cur.execute(
                    "SELECT append_audit_log(%s, %s, %s, %s::jsonb)",
                    (approver, "approval_granted", action_id, json.dumps({"state_hash": expected_state_hash, "new_version": expected_version + 1}))
                )
            return updated

        stale_rows = try_approve("alice@vela.internal", "act-l7-approval-001", "sha256:OLD-STALE-HASH", 1)
        fresh_rows = try_approve("alice@vela.internal", "act-l7-approval-001", "sha256:live-state-v1", 1)
        replay_rows = try_approve("bob@vela.internal", "act-l7-approval-001", "sha256:live-state-v1", 1)

# Re-verify full SHA-256 chain as auditor_ro
ro = psycopg.connect("postgresql://auditor_ro:auditor_ro_local_dev@127.0.0.1:55432/myautocontain")
with ro, ro.cursor() as cur:
    cur.execute("""
        SELECT seq,
               to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS ts_iso,
               actor, event_type, subject_id, payload::text AS payload_text,
               prev_hash, entry_hash
        FROM audit_log
        ORDER BY seq ASC
    """)
    cols = [d.name for d in cur.description]
    rows = [dict(zip(cols, row)) for row in cur.fetchall()]

expected_prev = "0" * 64
chain_intact = True
for r in rows:
    canonical = f"{r['prev_hash']}|{r['ts_iso']}|{r['actor']}|{r['event_type']}|{r['subject_id']}|{r['payload_text']}"
    if r["prev_hash"] != expected_prev or hashlib.sha256(canonical.encode()).hexdigest() != r["entry_hash"]:
        chain_intact = False
    expected_prev = r["entry_hash"]

report = {
    "audit_chain_rows": len(rows),
    "audit_chain_intact": chain_intact,
    "tamper_detected_on_mutation": json.load(open("practice/lesson-07/tamper-check.json"))["detected"],
    "stale_state_hash_rows_updated": stale_rows,
    "fresh_approval_rows_updated": fresh_rows,
    "duplicate_replay_rows_updated": replay_rows,
}

with open("practice/lesson-07/audit-verification.json", "w") as f:
    json.dump(report, f, indent=2)

print(json.dumps(report, indent=2))
PY
```

**Expected output:**
- `audit_chain_intact`: **`true`**
- `stale_state_hash_rows_updated`: **`0`** (logged as `approval_rejected_stale`)
- `fresh_approval_rows_updated`: **`1`**
- `duplicate_replay_rows_updated`: **`0`** (optimistic lock on `version` blocks double-approval!)

---

## Step 4 · Mini-project & self-check

Inspect `practice/lesson-07/audit-verification.json` and confirm every invariant is recorded (`audit_chain_intact: true`, `stale_state_hash_rows_updated: 0`, `fresh_approval_rows_updated: 1`, `duplicate_replay_rows_updated: 0`).

> **Pass:** Tampering any `audit_log` row breaks SHA-256 verification; stale `state_hash` or expired approval updates `0` rows and logs rejection.

### Quick self-check

1. Why does `append_audit_log(...)` acquire `pg_advisory_xact_lock(...)` before reading the chain head?
2. Why should high-volume per-request telemetry go into `access_events` instead of `audit_log`?
3. What prevents two on-call engineers from accidentally approving the same `pending_approval` action twice?

<details>
<summary>Check your answers</summary>

1. Without a transaction-scoped advisory lock, two concurrent replicas reading `ORDER BY seq DESC LIMIT 1` at the same instant would both read the same `prev_hash` and fork the SHA-256 chain.
2. Serializing every HTTP request through a global advisory lock would bottleneck throughput. `audit_log` is strictly for low-volume, high-integrity security-state transitions.
3. The atomic `WHERE status = 'pending_approval' AND state_hash = $3 AND version = $4` predicate: the first approval bumps `version` and flips `status` to `'human_approved'`, so the second attempt updates `0` rows.

</details>

<details>
<summary>Optional GCP Production Mapping (Cloud Logging Retention Lock & Cloud KMS)</summary>

- **Verified GCP Primitives:** **Cloud Logging Bucket Retention Lock** (`gcloud logging buckets update --locked`, CLI/API only) makes audit logs immutable at the cloud storage layer, and **Cloud KMS** (`EC_SIGN_P256_SHA256` via `asymmetricSign`) signs break-glass overrides and audit checkpoints with hardware-isolated keys.
- **Honest Boundaries:**
  - **Retention Lock is irreversible**—you cannot unlock or shorten retention once locked. Always test with a throwaway bucket using `--retention-days=1` (or skip `--locked` in personal sandbox projects).
  - Default Terraform uses `kms_protection_level = "SOFTWARE"` (**~$0.06/month** per active key version), with `HSM` (**~$2.50/month**, 24-hour destroy delay) exposed as an optional enterprise toggle.
- **Solo-Account Fallback:** Both Cloud Logging buckets and Software Cloud KMS keys work inside a single personal GCP project for pennies.

</details>

<details>
<summary>Second-pass build spec (architecture note)</summary>

In Lesson 9A an authenticated approver posts the reviewed `state_hash` and `version` to `/containment/actions/{action_id}/approve`. The controller locks the action, recomputes target state and checks both deadlines before applying the decision. The verification exercise above runs separately as `auditor_ro`.

</details>

---

[← Lesson 6: Partition Blast Budgets & Error-Rate Circuit Breakers](06-blast-budgets-and-breakers.md) · [Course Map](../README.md) · [Next: Lesson 8 — Simulate Bounded Containment, 4-Row Fail-Mode Matrix & Restart Sweep →](08-bounded-containment-simulation.md)
