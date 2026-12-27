# 6. Partition Blast Budgets & Error-Rate Circuit Breakers

Advanced · Core Track · [MyAutoContain learning project](../README.md)

**Goal** — Configure per-zone **`blast_budgets`** (`zone:orders`, `zone:billing`, `zone:vault`, `zone:staging`), wire an **error-rate circuit breaker** that halts runaway automated containment when 5xx errors spike, and verify that a reserved baseline **`emergency`** lane stays available for high-sensitivity protection.

---

## What you need

- Completed [Lesson 5](05-mid-flight-caep-revocation.md) with `myautocontain-db` running on `127.0.0.1:55432`
- Python 3.12+ virtual environment activated (`source .venv/bin/activate`)

---

## Before you start · The big picture

Automated containment at machine speed introduces a dangerous failure mode: **what if a buggy rule or noisy anomaly starts quarantining service after service across the whole warehouse?**

In Vela Fulfillment, every corridor has its own **Per-Corridor Fuse Box** (`blast_budgets`), plus a master **Error-Rate Circuit Breaker**:

1. **Per-Zone Partitioning (`lane_id`):** Each blast zone (`zone:staging`, `zone:orders`, `zone:billing`, `zone:vault`) gets its own `max_actions` and `max_affected_identities` ceiling inside a rolling time window (`window_seconds`). A storm in `zone:staging` can trip the staging fuse without touching `zone:vault` or `zone:billing`.
2. **Error-Rate Circuit Breaker (`circuit_breaker_error_rate`):** If automated containment pushes a zone's 5xx error rate above its threshold (e.g., `0.15` / `15%`), the breaker trips (`breaker_tripped = true`) and all further automated actions in that lane return `blocked_by_budget` until an engineer inspects and resets it.
3. **Reserved `emergency` Lane:** A separate `emergency` budget lane remains available for corroborated critical vault threats even if a standard zone lane is saturated.

```mermaid
flowchart TD
    ACT["Proposed Containment Action\n(lane = zone:staging)"] --> B1{"breaker_tripped\n== true?"}
    B1 -- "Yes" --> DENY["blocked_by_budget\n(breaker open)"]
    B1 -- "No" --> B2{"current_actions < max_actions?"}
    B2 -- "Yes" --> ALLOW["ENFORCE ACTION\ncurrent_actions += 1"]
    B2 -- "No" --> EM{"Vault-critical &\nemergency lane free?"}
    EM -- "Yes" --> ALLOW_E["USE emergency LANE"]
    EM -- "No" --> DENY2["blocked_by_budget\n(zone cap reached)"]
```

*(Note: Here we build the clean baseline budget and breaker mechanics. In [Lesson 11](11-decoy-saturation-defense.md), you will play red-team and attack this baseline with a decoy flood to see why `(lane_id, root_jti)` deduplication and emergency-lane rate limits are needed against adaptive adversaries!)*

---

## Step 1 · Inspect the seeded `blast_budgets` table in PostgreSQL

`deployment/init.sql` already seeded the five budget lanes. Inspect their default limits:

```bash
docker exec -i myautocontain-db psql -U postgres -d myautocontain <<'SQL'
SELECT lane_id, window_seconds, max_actions, max_affected_identities,
       circuit_breaker_error_rate, current_actions, breaker_tripped
FROM blast_budgets
ORDER BY lane_id;
SQL
```

**Check:** Confirm you see all 5 lanes: `emergency`, `zone:billing`, `zone:orders`, `zone:staging`, and `zone:vault`, with `breaker_tripped = f`.

---

## Step 2 · Predict what happens under a zone storm vs. a 5xx spike

**Predict before running the simulation:**
1. Suppose `zone:staging` has `max_actions = 3`, and 5 containment actions arrive for `zone:staging` in 60 seconds. How many execute, and what status do the 4th and 5th receive?
2. Suppose `zone:orders` sees its 5xx error rate climb to `0.22` (above `circuit_breaker_error_rate = 0.15`). What happens to the very next automated action in `zone:orders`?
3. While `zone:staging` is capped and `zone:orders`'s breaker is tripped, a corroborated `vault` pivot arrives. Can the **`emergency`** lane still handle it?

---

## Step 3 · Run the baseline blast-budget & circuit-breaker guardrails

Run this script to test all three guardrail behaviors and save your evidence report to `practice/lesson-06/budget-guardrails.json`:

```bash
mkdir -p practice/lesson-06
python3 - <<'PY'
import json

class BlastBudgetController:
    def __init__(self):
        self.lanes = {
            "zone:staging": {"max_actions": 3, "current_actions": 0, "breaker_threshold": 0.15, "breaker_tripped": False},
            "zone:orders":  {"max_actions": 3, "current_actions": 0, "breaker_threshold": 0.15, "breaker_tripped": False},
            "zone:billing": {"max_actions": 1, "current_actions": 0, "breaker_threshold": 0.05, "breaker_tripped": False},
            "zone:vault":   {"max_actions": 2, "current_actions": 0, "breaker_threshold": 0.10, "breaker_tripped": False},
            "emergency":    {"max_actions": 2, "current_actions": 0, "breaker_threshold": 0.50, "breaker_tripped": False},
        }

    def observe_error_rate(self, lane_id: str, error_rate: float):
        lane = self.lanes[lane_id]
        if error_rate >= lane["breaker_threshold"]:
            lane["breaker_tripped"] = True

    def request_action(self, lane_id: str, target_id: str, is_vault_critical: bool = False) -> dict:
        lane = self.lanes[lane_id]
        if lane["breaker_tripped"]:
            return {"lane": lane_id, "target_id": target_id, "status": "blocked_by_budget", "reason": "circuit_breaker_tripped"}
        if lane["current_actions"] < lane["max_actions"]:
            lane["current_actions"] += 1
            return {"lane": lane_id, "target_id": target_id, "status": "active", "reason": "within_zone_budget"}
        if is_vault_critical and not self.lanes["emergency"]["breaker_tripped"]:
            em = self.lanes["emergency"]
            if em["current_actions"] < em["max_actions"]:
                em["current_actions"] += 1
                return {"lane": "emergency", "target_id": target_id, "status": "active", "reason": "emergency_lane_fallback"}
        return {"lane": lane_id, "target_id": target_id, "status": "blocked_by_budget", "reason": "zone_max_actions_reached"}

ctrl = BlastBudgetController()
decisions = []

# 1. Fire 5 actions in zone:staging (cap = 3)
for i in range(1, 6):
    decisions.append(ctrl.request_action("zone:staging", f"jti-staging-{i:03d}"))

# 2. Simulate 22% 5xx error spike in zone:orders -> trips breaker (threshold 15%)
ctrl.observe_error_rate("zone:orders", 0.22)
decisions.append(ctrl.request_action("zone:orders", "jti-orders-001"))

# 3. Corroborated vault pivot arrives while staging is full -> emergency lane stays available
ctrl.lanes["zone:vault"]["current_actions"] = ctrl.lanes["zone:vault"]["max_actions"]  # assume vault lane full
decisions.append(ctrl.request_action("zone:vault", "jti-vault-pivot-001", is_vault_critical=True))

report = {
    "decisions": decisions,
    "final_lane_state": ctrl.lanes,
    "staging_blocked_count": sum(1 for d in decisions if d["lane"] == "zone:staging" and d["status"] == "blocked_by_budget"),
    "orders_breaker_blocked": any(d["lane"] == "zone:orders" and d["reason"] == "circuit_breaker_tripped" for d in decisions),
    "emergency_lane_succeeded": any(d["lane"] == "emergency" and d["status"] == "active" for d in decisions),
}

with open("practice/lesson-06/budget-guardrails.json", "w") as f:
    json.dump(report, f, indent=2)

print(json.dumps(report, indent=2))
PY
```

**Expected output:**
- `staging_blocked_count`: **`2`** (actions 4 and 5 blocked by `zone_max_actions_reached`).
- `orders_breaker_blocked`: **`true`** (`circuit_breaker_tripped`).
- `emergency_lane_succeeded`: **`true`** (`emergency_lane_fallback`).

---

## Step 4 · Mini-project & self-check

Verify `practice/lesson-06/budget-guardrails.json` records:
1. Per-zone budget enforcement in `zone:staging` (`3` active, `2` blocked).
2. Error-rate circuit breaker trip in `zone:orders` (`22% >= 15%`).
3. Successful fallback to the `emergency` lane for `jti-vault-pivot-001`.

> **Pass:** Per-zone budget caps bound blast radius and the error-rate breaker halts runaway actions while the `emergency` lane stays available.

### Quick self-check

1. Why do we partition `blast_budgets` by zone (`zone:staging`, `zone:orders`, `zone:billing`, `zone:vault`) instead of using one global counter?
2. What signal trips the circuit breaker, and what status do subsequent actions in that lane receive?
3. How could a clever attacker try to abuse this baseline budget design? (Hint: think about Lesson 11!)

<details>
<summary>Check your answers</summary>

1. Partitioning isolates noisy or misbehaving zones so a burst in `zone:staging` cannot starve containment capacity for `zone:vault` or `zone:billing`.
2. A zone's 5xx error rate meeting or exceeding `circuit_breaker_error_rate` sets `breaker_tripped = true`, causing subsequent automated actions in that lane to return `blocked_by_budget`.
3. An attacker could fire cheap decoy alerts to intentionally burn through `max_actions` (and even trigger `emergency`) before launching their real vault pivot—which you will defend against with `(lane_id, root_jti)` deduplication and per-zone emergency rate limits in [Lesson 11](11-decoy-saturation-defense.md)!

</details>

<details>
<summary>Second-pass build spec (architecture note)</summary>

In Lesson 9A (`control-plane`), every budget check runs inside a PostgreSQL transaction using `SELECT ... FROM blast_budgets WHERE lane_id = $1 FOR UPDATE` so concurrent replicas can never race past `max_actions`. The live service also deduplicates charges for each target during the budget window. Emergency actions require approval, can only shed scopes and are capped at two per source zone within the shared lane budget.

</details>

---

[← Lesson 5: Revoke Mid-Flight with CAEP, Lineage Eviction & Issuer Guard](05-mid-flight-caep-revocation.md) · [Course Map](../README.md) · [Next: Lesson 7 — Tamper-Evident Audit Chain & Atomic Stale-Approval Binding →](07-audit-chain-and-approvals.md)
