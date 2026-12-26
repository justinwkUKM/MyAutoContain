# 4. Degrade-Before-Kill Ladder & Blast-Radius Replay

Moderate · Core Track · [MyAutoContain learning project](../README.md)

**Goal** — Implement the 4-rung **degrade-before-kill containment ladder** (`1_observe → 2_shed_scope → 3_quarantine_lineage → 4_hard_kill`), enforce the `critical_tier=true` kill guard on `svc-billing`, and run an offline **blast-radius replay** so you know exactly what benign traffic would break before enforcing any action.

---

## What you need

- Completed [Lesson 3](03-detect-lateral-pivots.md) with `generated/*.jsonl` (`seed=42`) and `practice/lesson-03/detector-report.json`
- Python 3.12+ virtual environment activated (`source .venv/bin/activate`)

---

## Before you start · The big picture

Now we answer Core Question #2: **If we contain an identity automatically in seconds, what ordinary traffic breaks?**

In Vela Fulfillment's **Automatic Airlock Rails**, you never start by welding the doors shut on a whole warehouse wing. Instead, every containment decision climbs a bounded **4-rung ladder**:

| Rung | Name | What it does | Reversible? | Requires Human Approval? |
| --- | --- | --- | --- | --- |
| **1** | `1_observe` | Log enhanced telemetry and tag the lineage—zero traffic blocked. | Instant | No |
| **2** | `2_shed_scope` | Strip only risky scopes (e.g., `vault:read`, `billing:admin`) while leaving benign baseline scopes intact. | Auto-expires (TTL) | No |
| **3** | `3_quarantine_lineage` | Revoke the entire `root_jti` badge family tree and block new exchanges. | Auto-expires (TTL) | Only if `critical_tier=true` |
| **4** | `4_hard_kill` | Terminate the workload identity across all lineages. | Manual / break-glass | **Always** (`blocked_by_critical` on `critical_tier=true`) |

```mermaid
flowchart LR
    R1["Rung 1\n1_observe"] --> R2["Rung 2\n2_shed_scope\n(strip vault/admin)"]
    R2 --> R3["Rung 3\n3_quarantine_lineage\n(cut root_jti chain)"]
    R3 --> G{"critical_tier\n== true?"}
    G -- "Yes (svc-billing)" --> BLK["blocked_by_critical\n(0% benign billing drop)"]
    G -- "No (staging-worker)" --> R4["Rung 4\n4_hard_kill\n(pending_approval)"]
```

Before any rung fires, **offline blast-radius replay** simulates the proposed action against recent `access_events` to measure two numbers:
- `malicious_blocked`: how many suspicious requests the action stops.
- `benign_dropped`: how many ordinary requests (`novel_edge = false` on normal operations) would break.

---

## Step 1 · Predict the ladder outcome for three workloads

**Predict before running the replay script:**
1. **`staging-worker` (`critical_tier=false`):** Corroborated `depth=3` pivot hitting `/vault/secrets/*`. Which rung should it reach (`2_shed_scope` / `3_quarantine_lineage`), and how many benign billing requests does quarantining its `root_jti` drop?
2. **`agent-refund-bot` (`critical_tier=false`):** Authorized agent looping `billing:admin` and `vault:read`. If we apply **`2_shed_scope`** (stripping `billing:admin` and `vault:read` while keeping `orders:read`), does its non-sensitive baseline work survive?
3. **`svc-billing` (`critical_tier=true`):** Suppose a misconfigured rule tries to propose **`4_hard_kill`** on `svc-billing`. What status must the Policy Administrator (`PA`) return?

---

## Step 2 · Run the 4-rung ladder & offline blast-radius replay

Run this script to evaluate the ladder and replay every proposed action against `generated/access_events.jsonl`, saving the results to `practice/lesson-04/blast-replay-report.json`:

```bash
mkdir -p practice/lesson-04
python3 - <<'PY'
import json

with open("generated/identities.jsonl") as f:
    identities = {r["identity_id"]: r for r in map(json.loads, f)}

with open("generated/access_events.jsonl") as f:
    events = [json.loads(line) for line in f]

with open("practice/lesson-03/detector-report.json") as f:
    detections = json.load(f)["detections"]

def evaluate_ladder(target_identity_id: str, root_jti: str, proposed_rung: str, shed_scopes: list[str]):
    ident = identities[target_identity_id]
    critical = ident["critical_tier"]

    # Hard guard: critical_tier=true can NEVER be auto-killed
    if critical and proposed_rung in ("3_quarantine_lineage", "4_hard_kill"):
        return {
            "identity_id": target_identity_id,
            "root_jti": root_jti,
            "proposed_rung": proposed_rung,
            "status": "blocked_by_critical",
            "benign_dropped": 0,
            "malicious_blocked": 0,
            "benign_drop_rate_pct": 0.0,
        }

    # Replay proposed action against historical access_events
    benign_total = 0
    benign_dropped = 0
    malicious_blocked = 0

    for ev in events:
        if ev["identity_id"] != target_identity_id:
            continue
        is_benign = (not ev["novel_edge"]) and ev["required_scope"] not in ("billing:admin", "vault:read", "vault:write")
        if is_benign:
            benign_total += 1

        would_block = False
        if proposed_rung == "2_shed_scope":
            would_block = (ev["root_jti"] == root_jti) and (ev["required_scope"] in shed_scopes)
        elif proposed_rung == "3_quarantine_lineage":
            would_block = (ev["root_jti"] == root_jti)
        elif proposed_rung == "4_hard_kill":
            would_block = True

        if would_block:
            if is_benign:
                benign_dropped += 1
            else:
                malicious_blocked += 1

    drop_rate = round((benign_dropped / benign_total) * 100, 2) if benign_total else 0.0
    status = "active" if proposed_rung in ("2_shed_scope", "3_quarantine_lineage") else "pending_approval"
    return {
        "identity_id": target_identity_id,
        "root_jti": root_jti,
        "proposed_rung": proposed_rung,
        "shed_scopes": shed_scopes,
        "status": status,
        "benign_total": benign_total,
        "benign_dropped": benign_dropped,
        "malicious_blocked": malicious_blocked,
        "benign_drop_rate_pct": drop_rate,
    }

results = []
for det in detections:
    if "lateral_pivot_novel_edge_and_depth" in det["reasons"]:
        # Step 1: Shed risky scopes, then escalate to Rung 3 lineage quarantine
        results.append(evaluate_ladder(det["identity_id"], det["root_jti"], "2_shed_scope", ["vault:read", "vault:write", "billing:admin"]))
        results.append(evaluate_ladder(det["identity_id"], det["root_jti"], "3_quarantine_lineage", []))
    elif "rogue_agent_sensitive_velocity" in det["reasons"]:
        # Degrade-before-kill: strip sensitive scopes first without killing benign reads
        results.append(evaluate_ladder(det["identity_id"], det["root_jti"], "2_shed_scope", ["billing:admin", "vault:read"]))

# Stress test: prove critical_tier=true guard blocks an attempted hard kill on svc-billing
billing_id = next(i for i in identities if "svc-billing" in i)
results.append(evaluate_ladder(billing_id, "jti-billing-test", "4_hard_kill", []))

with open("practice/lesson-04/blast-replay-report.json", "w") as f:
    json.dump({"replay_results": results}, f, indent=2)

print(json.dumps(results, indent=2))
PY
```

**Expected output:**
- `staging-worker` cleanly escalates through `2_shed_scope` → `3_quarantine_lineage` (`status: "active"`), blocking the pivot calls.
- `agent-refund-bot` degrades at `2_shed_scope` (`status: "active"`), stopping its runaway `billing:admin` / `vault:read` loop with `0%` benign read drop.
- `svc-billing` (`critical_tier=true`) returns **`"status": "blocked_by_critical"`** with **`0` benign billing drops** (`0.0%`).

---

## Step 3 · Record a containment action in PostgreSQL

Verify how `containment_actions` stores a bounded, time-limited (`ttl_seconds = 900`) action in PostgreSQL:

```bash
docker exec -i myautocontain-db psql -U postgres -d myautocontain <<'SQL'
INSERT INTO containment_actions (
    action_id, incident_id, target_type, target_id, rung, mode,
    shed_scopes, budget_lane, reason_evidence, ttl_seconds, expires_at,
    state_hash, status
) VALUES (
    'act-l4-demo-001', 'inc-l4-demo', 'lineage', 'jti-demo-root-001',
    '3_quarantine_lineage', 'enforce', ARRAY['vault:read'], 'zone:staging',
    '{"reason":"lateral_pivot_novel_edge_and_depth","depth":3}'::jsonb,
    900, now() + interval '900 seconds', 'sha256:demo-l4-state', 'active'
)
ON CONFLICT (action_id) DO NOTHING;

SELECT action_id, target_id, rung, ttl_seconds, status
FROM containment_actions
WHERE action_id = 'act-l4-demo-001';
SQL
```

**Check:** Notice that `ttl_seconds` and `expires_at` are `NOT NULL` in `deployment/init.sql`—the database schema itself refuses to store an unbounded, permanent automated block.

---

## Step 4 · Mini-project & self-check

Review `practice/lesson-04/blast-replay-report.json` and confirm all three cases (`staging-worker`, `agent-refund-bot`, and the blocked `svc-billing` kill attempt) are present with their `status` and `benign_drop_rate_pct`.

> **Pass:** `staging-worker` escalates to Rung 2/3 while `svc-billing` (`critical_tier=true`) is hard-blocked from kill (`0%` benign billing drop).

### Quick self-check

1. Why do we apply `2_shed_scope` to `agent-refund-bot` before jumping straight to `4_hard_kill`?
2. Why does `deployment/init.sql` enforce `ttl_seconds NOT NULL` and `expires_at NOT NULL` on `containment_actions`?
3. What happens if an automated detector misclassifies `svc-billing` and requests `4_hard_kill`?

<details>
<summary>Check your answers</summary>

1. `2_shed_scope` strips only the abused high-privilege scopes (`billing:admin`, `vault:read`) while keeping benign baseline operations alive—minimizing blast radius while still stopping the damage.
2. Every automated containment action must be time-bounded so a stale or faulty rule automatically expires and rolls back rather than causing a permanent outage.
3. Because `svc-billing` has `critical_tier = true`, the guard rejects the kill with `status = 'blocked_by_critical'`, guaranteeing `0%` benign billing disruption.

</details>

<details>
<summary>Optional GCP Production Mapping (IAM Conditions, IAM v2 Deny & VPC-SC)</summary>

- **Verified GCP Primitives:** Map the 4-rung ladder cleanly to Google Cloud:
  - **Rung 2 (`RESTRICT` / `2_shed_scope`):** **IAM Conditions** (time-bounded or resource-scoped bindings).
  - **Rung 3 (`CONTAIN` / `3_quarantine_lineage`):** **IAM v2 Deny Policies** (project-level, using FQDN permissions such as `secretmanager.googleapis.com/versions.access`).
  - **Rung 4 (`ISOLATE` / `4_hard_kill`):** **VPC-SC Enforced** perimeter or service account disable (human-approved only).
- **Honest Boundary:** IAM v2 Deny Policies only support a **whitelisted subset of permissions** (wildcards like `*/*` are rejected by GCP). Always include explicit **`exceptionPrincipals`** for your break-glass admin group and `svc-billing` (`critical_tier=true`) so an automated deny policy can never lock you out or kill production billing.
- **Solo-Account Fallback:** Project-level IAM v2 Deny Policies and IAM Conditions work in any single personal GCP project (no GCP Organization required).

</details>

<details>
<summary>Second-pass build spec (architecture note)</summary>

In Lesson 9A, `control-plane` runs offline blast-radius replay against the last 15 minutes of `access_events` before promoting any proposed action to `active`. In Lesson 8, you will add the **4-Row Fail-Mode Matrix** for what each tier (`token-issuer`, `vault`, `svc-billing`, `svc-orders`) does when the database itself becomes unreachable.

</details>

---

[← Lesson 3: Detect Lateral Pivots & Rogue Agent Loops](03-detect-lateral-pivots.md) · [Course Map](../README.md) · [Next: Lesson 5 — Revoke Mid-Flight with CAEP, Lineage Eviction & Issuer Guard →](05-mid-flight-caep-revocation.md)
