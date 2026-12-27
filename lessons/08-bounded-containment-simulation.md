# 8. Simulate Bounded Containment, 4-Row Fail-Mode Matrix & Restart Sweep

Advanced · Core Track Capstone · [MyAutoContain learning project](../README.md)

**Goal** — Wire the complete offline **NIST SP 800-207** `PE → PA → PEP` containment loop, implement and test the **4-Row Fail-Mode Matrix** under a simulated `>30s` database / control-plane outage (preserving cached revocations), verify the global **`CONTAIN_KILL_SWITCH=1`** stop switch, and test **`control-plane` restart reload + downtime expiry sweep** (`900s` TTL rollback).

---

## What you need

- Completed [Lesson 7](07-audit-chain-and-approvals.md) with `myautocontain-db` running on `127.0.0.1:55432`
- Python 3.12+ virtual environment activated (`source .venv/bin/activate`)

---

## Before you start · The big picture

You now have every piece of a bounded autonomous containment engine: SPIFFE/RFC 8693 lineages (L1), trust-edge baselines (L2), deterministic pivot/loop detectors (L3), the 4-rung ladder (L4), mid-flight CAEP revocation (L5), partitioned blast budgets (L6), and a tamper-evident audit chain (L7).

Now we stress-test the hardest real-world operational question: **What happens when the database or control plane itself goes dark for more than 30 seconds, or restarts while actions expire?**

In Vela Fulfillment's **Outage Airlock Rules**, every service tier follows an explicit **4-Row Fail-Mode Matrix**:

| Service | Tier | Outage Behavior (`DB / Control-Plane Outage > 30s`) |
| --- | --- | --- |
| `token-issuer` | Auth / Delegation | **Fail-closed** on `/token/exchange` (never mint child tokens when lineage revocation state is unreadable). |
| `vault` | High-sensitivity | **Fail-closed** on write, admin, and novel edges. |
| `svc-billing` | `critical_tier=true` | **Fail-degraded**: baseline allowlisted edges for valid unexpired SVIDs only; block novel edges, scope escalations, and new exchanges; never global kill. |
| `svc-orders` | Standard | **Fail-closed** on novel edges; **fail-open** on baseline reads with degraded-mode telemetry logged. |

> **Outage Snapshot & Cold-Start Invariant:** During a DB outage, `pep-gateway` enforces from its **last-known-good in-memory snapshot** of **both** `baseline_targets` and active `revoked`/`quarantined` `root_jti`s—so a database outage **never** un-revokes a previously quarantined attacker! And if a brand-new `pep-gateway` cold-starts with no reachable DB, its `/readyz` probe returns **`503`** instead of serving blind traffic.

```mermaid
flowchart LR
    PE["Policy Engine (PE)\nDetect + Evidence"] --> PA["Policy Admin (PA)\nLadder + Budgets + Audit"]
    PA -- "CAEP + Snapshot" --> PEP["Policy Enforcement Point (PEP)\nLive Enforcement"]
    DB[("PostgreSQL 17")] -. "Outage > 30s" .-> PEP
    PEP --> FM["4-Row Fail-Mode Matrix\n(preserves cached revocations)"]
    KS["CONTAIN_KILL_SWITCH=1"] -. "Emergency halt" .-> PA
```

---

## Step 1 · Predict all 4 Fail-Mode Matrix outcomes + kill switch + restart sweep

**Predict before running the simulation:**
1. During a `>30s` DB outage:
   - `staging-worker` (already quarantined in `pep-gateway`'s snapshot) calls `svc-orders` on a baseline read. Allowed or blocked?
   - A clean `svc-billing` badge calls `svc-orders` (baseline edge) vs. `/vault/secrets/*` (novel edge). Which succeeds?
   - Any service calls `token-issuer /token/exchange`. Allowed or failed closed?
   - A cold-started `pep-gateway` with no DB snapshot receives `/readyz`. `200` or `503`?
2. When `CONTAIN_KILL_SWITCH=1` is set, does `control-plane` enforce new automated blocks or drop back to `1_observe`?
3. When `control-plane` restarts after 15 minutes of downtime and sweeps expired `containment_actions` (`ttl_seconds = 900`), what should happen to a `root_jti` that has **no** other active actions covering it vs. one that still has another active action?

---

## Step 2 · Run the offline bounded containment & 4-Row Fail-Mode simulation

Run this complete offline `PE → PA → PEP` simulation and write the structured log to `practice/lesson-08/simulation-log.json`:

```bash
mkdir -p practice/lesson-08
python3 - <<'PY'
import json

class SimulatedMesh:
    def __init__(self):
        self.db_reachable = True
        self.kill_switch = False
        # Last-known-good in-memory snapshot held by warm pep-gateway
        self.snapshot_baselines = {
            "svc-orders":  {"svc-billing:/billing/charge", "svc-orders:/orders/status"},
            "svc-billing": {"svc-orders:/orders/status", "vault:/vault/rotate"},
            "staging-worker": {"svc-orders:/orders/status"},
        }
        self.snapshot_revoked_roots = {"jti-artex-root-001"}

    def pep_readyz(self, cold_start: bool) -> int:
        if cold_start and not self.db_reachable:
            return 503
        return 200

    def token_issuer_exchange(self, root_jti: str) -> tuple[bool, str]:
        if not self.db_reachable:
            return False, "fail_closed_db_unreachable"
        if root_jti in self.snapshot_revoked_roots:
            return False, "root_lineage_quarantined"
        return True, "exchanged"

    def pep_decide(self, caller: str, root_jti: str, target_service: str, resource: str, action: str, valid_svid: bool = True) -> tuple[bool, str]:
        edge = f"{target_service}:{resource}"
        is_novel = edge not in self.snapshot_baselines.get(caller, set())

        # Outage Snapshot Invariant: never un-revoke quarantined roots!
        if root_jti in self.snapshot_revoked_roots:
            return False, "blocked_cached_revocation"

        if not self.db_reachable:
            if target_service == "vault":
                if action in ("write", "admin") or is_novel:
                    return False, "vault_fail_closed"
                return True, "vault_baseline_read"
            if caller == "svc-billing" or target_service == "svc-billing":
                if valid_svid and not is_novel:
                    return True, "billing_fail_degraded_baseline_allow"
                return False, "billing_fail_degraded_block_novel"
            if target_service == "svc-orders":
                if is_novel:
                    return False, "orders_fail_closed_novel"
                return True, "orders_fail_open_baseline_read_logged"

        return (not is_novel), ("allow" if not is_novel else "block_novel")

    def control_plane_enforce(self, rung: str) -> str:
        if self.kill_switch:
            return "halted_by_kill_switch_observe_only"
        return f"enforced_{rung}"

mesh = SimulatedMesh()

# Phase 1: Simulate >30s DB Outage
mesh.db_reachable = False
outage_checks = {
    "cold_start_readyz_status": mesh.pep_readyz(cold_start=True),
    "warm_readyz_status": mesh.pep_readyz(cold_start=False),
    "row1_token_issuer_exchange": mesh.token_issuer_exchange("jti-clean-root"),
    "row2_vault_write_or_novel": mesh.pep_decide("staging-worker", "jti-clean-root", "vault", "/vault/secrets/export", "write"),
    "row3_billing_baseline_ok": mesh.pep_decide("svc-billing", "jti-billing-clean", "svc-orders", "/orders/status", "read"),
    "row3_billing_novel_blocked": mesh.pep_decide("svc-billing", "jti-billing-clean", "vault", "/vault/secrets/export", "read"),
    "row4_orders_baseline_read_ok": mesh.pep_decide("staging-worker", "jti-clean-root", "svc-orders", "/orders/status", "read"),
    "row4_orders_novel_blocked": mesh.pep_decide("staging-worker", "jti-clean-root", "svc-orders", "/orders/admin-export", "read"),
    "cached_revocation_preserved": mesh.pep_decide("staging-worker", "jti-artex-root-001", "svc-orders", "/orders/status", "read"),
}

# Phase 2: Test CONTAIN_KILL_SWITCH=1
mesh.db_reachable = True
mesh.kill_switch = True
kill_switch_decision = mesh.control_plane_enforce("3_quarantine_lineage")

with open("practice/lesson-08/matrix.json","w") as f:
    json.dump({"checks":outage_checks,"switch":kill_switch_decision},f)
print("Outage Matrix Checks:", json.dumps(outage_checks, indent=2))
print("Kill Switch Decision:", kill_switch_decision)
PY
```

**Check:** Confirm every single row of the 4-Row Fail-Mode Matrix behaves as predicted, `cold_start_readyz_status == 503`, `cached_revocation_preserved == [false, "blocked_cached_revocation"]`, and `kill_switch_decision == "halted_by_kill_switch_observe_only"`.

---

## Step 3 · Run the `control-plane` restart downtime expiry sweep in PostgreSQL

When `control-plane` restarts after downtime, it runs a concurrency-safe startup sweep (`SELECT ... FOR UPDATE SKIP LOCKED` + `UPDATE ... RETURNING`) as `engine_writer`. It expires overdue `containment_actions`, restores `token_lineages.status = 'active'` **only** when no other `active` action still covers that `root_jti`, and appends one rollback entry via `append_audit_log(...)` per returned row.

Run this exact transactional sweep against PostgreSQL and save the complete Lesson 8 artifact to `practice/lesson-08/simulation-log.json`:

```bash
python3 - <<'PY'
import json
import psycopg

conn = psycopg.connect("postgresql://engine_writer:engine_writer_local_dev@127.0.0.1:55432/myautocontain")

with conn:
    with conn.cursor() as cur:
        # 1. Seed a quarantined lineage + an already-expired 900s containment action
        cur.execute("""
            INSERT INTO token_lineages (
                jti, root_jti, parent_jti, identity_id, depth,
                issued_scopes, effective_scopes, issued_at, expires_at, status, revoked_at
            ) VALUES (
                'jti-l8-sweep-root', 'jti-l8-sweep-root', NULL,
                'spiffe://vela.internal/ns/staging/sa/staging-worker', 1,
                ARRAY['orders:read'], '{}', now() - interval '20 minutes', now() + interval '10 minutes',
                'quarantined', now() - interval '16 minutes'
            )
            ON CONFLICT (jti) DO UPDATE
            SET status = 'quarantined', effective_scopes = '{}', revoked_at = now() - interval '16 minutes'
        """)

        cur.execute("""
            INSERT INTO containment_actions (
                action_id, incident_id, target_type, target_id, rung, mode,
                shed_scopes, budget_lane, reason_evidence, ttl_seconds, expires_at,
                state_hash, status
            ) VALUES (
                'act-l8-expired-001', 'inc-l8', 'lineage', 'jti-l8-sweep-root',
                '3_quarantine_lineage', 'enforce', ARRAY['orders:read'], 'zone:staging',
                '{"reason":"sim_ttl_test"}'::jsonb, 900, now() - interval '1 minute',
                'sha256:l8-state', 'active'
            )
            ON CONFLICT (action_id) DO UPDATE
            SET status = 'active', expires_at = now() - interval '1 minute'
        """)

        # 2. Startup expiry sweep (SKIP LOCKED + RETURNING + conditional lineage restore + audit)
        cur.execute("""
            WITH expired_rows AS (
                SELECT action_id, target_type, target_id
                FROM containment_actions
                WHERE status = 'active' AND expires_at <= now()
                FOR UPDATE SKIP LOCKED
            )
            UPDATE containment_actions ca
            SET status = 'expired'
            FROM expired_rows er
            WHERE ca.action_id = er.action_id
            RETURNING ca.action_id, ca.target_type, ca.target_id
        """)
        swept = cur.fetchall()

        restored_roots = []
        for action_id, target_type, target_id in swept:
            if target_type == "lineage":
                cur.execute("""
                    SELECT count(*) FROM containment_actions
                    WHERE target_type = 'lineage' AND target_id = %s AND status = 'active'
                """, (target_id,))
                remaining_active = cur.fetchone()[0]
                if remaining_active == 0:
                    cur.execute("""
                        UPDATE token_lineages
                        SET status = 'active', effective_scopes = issued_scopes, revoked_at = NULL
                        WHERE root_jti = %s
                    """, (target_id,))
                    restored_roots.append(target_id)
            cur.execute(
                "SELECT append_audit_log(%s, %s, %s, %s::jsonb)",
                ("control-plane", "action_expired_rollback", action_id, json.dumps({"target_id": target_id, "restored": target_id in restored_roots}))
            )

        cur.execute("SELECT status, effective_scopes FROM token_lineages WHERE jti = 'jti-l8-sweep-root'")
        final_status, final_scopes = cur.fetchone()

matrix = json.load(open("practice/lesson-08/matrix.json"))
checks = matrix["checks"]
expected = {"row1_token_issuer_exchange":False,"row2_vault_write_or_novel":False,
    "row3_billing_baseline_ok":True,"row3_billing_novel_blocked":False,
    "row4_orders_baseline_read_ok":True,"row4_orders_novel_blocked":False}
sim_log = {
    "fail_mode_matrix_verified": all(checks[key][0]==value for key,value in expected.items()),
    "cold_start_readyz_503": checks["cold_start_readyz_status"]==503,
    "cached_revocations_preserved_during_outage": checks["cached_revocation_preserved"][0] is False,
    "kill_switch_halts_enforcement": matrix["switch"]=="halted_by_kill_switch_observe_only",
    "restart_expiry_sweep": {
        "expired_actions_swept": [r[0] for r in swept],
        "restored_lineages": restored_roots,
        "final_lineage_status": final_status,
        "final_effective_scopes": final_scopes,
    },
}

with open("practice/lesson-08/simulation-log.json", "w") as f:
    json.dump(sim_log, f, indent=2)

print(json.dumps(sim_log, indent=2))
PY
```

**Expected output:**
- `expired_actions_swept` includes `"act-l8-expired-001"`.
- `restored_lineages` includes `"jti-l8-sweep-root"`.
- `final_lineage_status` is **`"active"`** with `final_effective_scopes: ["orders:read"]`.

---

## Step 4 · Mini-project & self-check

Review `practice/lesson-08/simulation-log.json` and confirm all four operational safety properties are verified:
1. All 4 rows of the **Fail-Mode Matrix** (`token-issuer`, `vault`, `svc-billing`, `svc-orders`) plus preserved cached revocations and cold-start `/readyz = 503`.
2. `CONTAIN_KILL_SWITCH=1` halts automated enforcement.
3. Restart downtime expiry sweep expires overdue actions, restores unblocked lineages, and emits an `append_audit_log(...)` entry.

> **Pass:** Simulated `>30s` DB outage matches all 4 Fail-Mode Matrix rows (preserving cached revocations), kill switch halts enforcement, and restart sweeps expired actions while restoring unblocked lineages.

### Quick self-check

1. Why must `pep-gateway` keep **both** `baseline_targets` and active `revoked`/`quarantined` `root_jti`s in its outage snapshot?
2. Why does `control-plane`'s restart sweep use `FOR UPDATE SKIP LOCKED` and check `remaining_active == 0` before restoring a lineage?
3. Why should `pep-gateway` `/readyz` return `503` on a cold start when the DB is unreachable?

<details>
<summary>Check your answers</summary>

1. If the snapshot held only `baseline_targets` without revoked `root_jti`s, a database outage (or an attacker intentionally DoS'ing the DB) would un-revoke quarantined lineages and let them back in.
2. `FOR UPDATE SKIP LOCKED` prevents two restarting replicas from double-sweeping the same action, and checking `remaining_active == 0` ensures expiring one old action never un-quarantines a lineage that is still covered by a newer active action.
3. A cold-started `pep-gateway` has an empty revocation snapshot; serving requests without loading active revocations first would violate the fail-closed revocation invariant.

</details>

<details>
<summary>Second-pass build spec (architecture note)</summary>

You have completed the **Core Track (`Lessons 1–8`)**! Every mechanism you built here promotes directly into the live Docker Compose HA mesh in [Lesson 9A](09a-local-enterprise-mesh.md), or you can jump straight into advanced adversarial defense in [Lesson 10](10-multi-worker-fan-in.md). Both post-core tracks run directly on `main` and are 100% independent.

</details>

---

## Choose your next independent optional track

Congratulations on finishing the Core Track! From here, pick **either** path in any order:

- **Enterprise Deployment Track (Live HA Mesh + GCP):** [Next: Lesson 9A — Local Enterprise-Pattern Mesh →](09a-local-enterprise-mesh.md)
- **Advanced Local Track (No Cloud Required):** [Next: Lesson 10 — Target-Centric Multi-Worker Fan-In Detection →](10-multi-worker-fan-in.md)

[← Lesson 7: Tamper-Evident Audit Chain & Atomic Stale-Approval Binding](07-audit-chain-and-approvals.md) · [Course Map](../README.md)
