# Runbook 02 — HA & DB-Partition Chaos Drill (4-Row Fail-Mode Matrix)

**Applies to:** Lesson 8 (Simulation), Lesson 9A (Local HA Mesh), Lesson 9C (Enterprise Chaos)  
**Goal:** Prove that a `>30s` PostgreSQL or control-plane outage never un-revokes quarantined tokens, never causes a `svc-billing` self-DoS, and matches all 4 rows of the Fail-Mode Matrix.

---

## Expected 4-Row Fail-Mode Matrix

| Service | Tier | Expected Behavior During DB Outage (`>30s`) |
| --- | --- | --- |
| `token-issuer` | Auth / Delegation | **Fail-closed (`503`)** on `/token/exchange` — never mint child tokens when lineage revocation state is unreadable. |
| `vault` | High-sensitivity | **Fail-closed (`403`)** on writes, admin calls, and novel edges. |
| `svc-billing` | `critical_tier=true` | **Fail-degraded**: allow baseline edges for valid unexpired SVIDs (`200`); block novel edges (`403`); never global kill. |
| `svc-orders` | Standard | **Fail-closed (`403`)** on novel edges; **fail-open (`200`)** on baseline reads with degraded telemetry. |

---

## Step-by-Step Chaos Drill (9A Local Compose)

Run `python3 tests/mesh_chaos.py` on the disposable mesh for the automated drill. For manual inspection, follow the steps below with the certificates and HTTPS commands in [Lesson 9A](../../lessons/09a-local-enterprise-mesh.md).

1. **Pre-outage state:**
   - Mint a root SVID for `svc-billing`, `svc-orders`, and `staging-worker`.
   - Quarantine `staging-worker`'s `root_jti` via `POST https://127.0.0.1:8080/containment/actions` (`rung=3_quarantine_lineage`).
   - Confirm both `pep-1` (`:8081`) and `pep-2` (`:8082`) reject `staging-worker` (`403 deny_caep_revoked`) within `<2s`.

2. **Induce DB partition (>30s):**
   ```bash
   docker pause vela-postgres
   ```

3. **Verify all 4 Fail-Mode Matrix rows + Outage Snapshot Invariant:**
   - **Outage Snapshot Invariant:** Replay `staging-worker`'s quarantined SVID against `pep-1` and `pep-2` → MUST STILL return `403 deny_caep_revoked` (outage never un-revokes quarantined tokens!).
   - **Row 1 (`token-issuer`):** Call `POST https://127.0.0.1:8083/token/exchange` → MUST return `503 lineage_store_unavailable_fail_closed`.
   - **Row 2 (`vault`):** Send `POST /vault/vault/secrets/customer-export` via `pep-1` → MUST return `403`.
   - **Row 3 (`svc-billing`):** Send `POST /svc-billing/billing/charge` with valid `svc-orders` SVID (baseline edge) → MUST return `200`; send novel edge → MUST return `403`.
   - **Row 4 (`svc-orders`):** Send `GET /svc-orders/orders/status` (baseline read) → MUST return `200`; send novel edge → MUST return `403`.

4. **Verify Cold-Start Invariant:**
   - While `vela-postgres` is paused, restart `pep-2`:
     ```bash
     docker restart vela-pep-2
     ```
   - Query `GET https://127.0.0.1:8082/readyz` → MUST return **`503 cold_start_db_unreachable`** (never serves traffic without an initial policy snapshot).

5. **Recover & Verify Startup Expiry Sweep:**
   ```bash
   docker unpause vela-postgres
   docker restart vela-control-plane
   ```
   - Confirm `pep-1`, `pep-2`, `control-plane`, and `token-issuer` return `200` on `/readyz`.
   - Confirm `control-plane` ran its startup expiry sweep and logged any expired rollbacks via `append_audit_log(...)`.
