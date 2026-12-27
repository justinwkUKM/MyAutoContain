# 11. Defeating Decoy Saturation & Emergency-Lane Abuse

Advanced · Advanced Local Track · Local Python + PostgreSQL 17 · [MyAutoContain learning project](../README.md)

**Goal** — Attack Lesson 6's baseline blast budgets with `decoy_flood_budget_exhaust` to see budget exhaustion happen firsthand, then harden your budget engine with row locking, `(lane_id, root_jti)` deduplication, a per-zone rate-limited `emergency` lane, and active CAEP eviction.

---

## Before you start · The big picture

In Lesson 6, you installed per-zone fuse boxes (`blast_budgets`) so a buggy detector could never shut down the whole Vela Fulfillment warehouse. Now think like a clever adversary who knows you have fuse boxes:

> *"If the staging corridor fuse trips after 3 automated lockouts, I will deliberately send 6 noisy decoy workers to trip every fuse—and even poke the emergency override circuit with fake vault alarms—then 90 seconds later, while the fuse boxes are exhausted, my real thief walks straight into the vault!"*

That attack is called **Decoy Saturation** (also known as **budget exhaustion** or **defensive-control starvation**). And if your `emergency` lane has no rate limit or allows blind `4_hard_kill`, the attacker can either drain it too or trick it into killing a critical service.

```mermaid
flowchart TD
    Flood["6 Noisy Decoys + Vault-Decoy Probes"] --> Naive["Lesson 6 Baseline Budget (No Dedup / Uncapped Emergency)"]
    Naive -->|"Budget exhausted!"| Miss["90s-Delayed Clean Vault Pivot Slips Through"]
    Flood --> Hardened["Hardened Budget Engine"]
    Hardened --> L1["1. SELECT ... FOR UPDATE + (lane_id, root_jti) Dedup"]
    Hardened --> L2["2. Per-Zone Rate-Limited Emergency Lane (Rung 2 / Target Throttle Only)"]
    Hardened --> L3["3. Active CAEP Eviction Stops Repeat Triggers"]
    L1 & L2 & L3 --> Catch["Clean Vault Pivot Caught (0% Exfil, <1% Benign Impact)"]
```

---

## What you need

- **Python 3.12+** and your local **PostgreSQL 17** container
- Generated telemetry (`python3 scripts/generate_telemetry.py --seed 42 --out-dir generated`)
- Save your lab output in `practice/lesson-11/`

---

## Step 1 · Attack Lesson 6's baseline budgets first!

Before fixing anything, watch the vulnerability fail with your own eyes. Inspect the `decoy_flood_budget_exhaust` scenario in `generated/access_events.jsonl` and replay it against a naive Lesson 6 budget (`max_actions = 3` per lane, no deduplication, no active CAEP eviction).

**Predict:** If 6 noisy decoy workers fire repeated probes (generating multiple alerts per `root_jti`) followed 90 seconds later by a clean `vault` pivot, what happens when the clean pivot arrives? *(The naive budget counter is already maxed out, so the clean `vault` pivot is `blocked_by_budget` and leaks vault data!)*

**Run:**

```bash
python3 - <<'PY'
import json

events = []
with open("generated/access_events.jsonl") as f:
    for line in f:
        ev = json.loads(line)
        if ev.get("scenario") == "decoy_flood_budget_exhaust":
            events.append(ev)

print("Total events in decoy_flood_budget_exhaust:", len(events))

# Simulate naive Lesson 6 budget (no dedup, max_actions=3 per lane)
naive_counts = {"zone:staging": 0, "zone:orders": 0, "zone:vault": 0}
max_actions = 3
blocked_pivots = 0

for ev in events:
    if not ev.get("novel_edge"):
        continue
    lane = ev["source_zone"]
    if ev.get("target_service") == "vault":
        lane = "zone:vault"
    if naive_counts.get(lane, 0) < max_actions:
        naive_counts[lane] = naive_counts.get(lane, 0) + 1
    else:
        if ev.get("target_service") == "vault":
            blocked_pivots += 1

print("Naive lane counts:", naive_counts)
print("Vault pivots missed due to budget exhaustion:", blocked_pivots)
PY
```

**Check:** Notice how duplicate probes from the same noisy decoy lineages rapidly burn through `max_actions = 3` and cause subsequent vault pivot events to be missed (`blocked_pivots > 0`).

---

## Step 2 · Harden 1 — `SELECT ... FOR UPDATE` + `(lane_id, root_jti)` deduplication

Why did 6 noisy decoys drain the budget so fast? Two reasons:
1. **No deduplication:** When one decoy `root_jti` fires 5 noisy requests before its cache clears, a naive counter charges the blast budget 5 times instead of **1 time**.
2. **Race conditions:** Two concurrent alerts reading `current_actions = 2` at the same millisecond can both increment it without row-level locking, causing counter drift.

Fix both inside a single PostgreSQL transaction:

```sql
BEGIN;

-- 1. Lock the budget lane row so concurrent workers serialize cleanly
SELECT current_actions, max_actions, breaker_tripped
FROM blast_budgets
WHERE lane_id = 'zone:staging'
FOR UPDATE;

-- 2. Check whether this (lane_id, root_jti) already has an active windowed action
SELECT COUNT(*) AS already_counted
FROM containment_actions
WHERE budget_lane = 'zone:staging'
  AND target_id = 'jti-demo-root-001'
  AND charged_at > now() - interval '300 seconds';

-- 3. Only increment current_actions if already_counted = 0!
COMMIT;
```

**Why this matters:** A noisy decoy lineage can send 1 or 1,000 probes—it only ever consumes **1** budget slot per `(lane_id, root_jti)` window, and `SELECT ... FOR UPDATE` guarantees zero counter drift under concurrency.

---

## Step 3 · Harden 2 — Per-zone rate-limited `emergency` lane + active CAEP eviction

Even with deduplication, what if an attacker spins up 6 *distinct* decoy lineages to fill `zone:staging`, plus sends fake vault-decoy probes to try to exhaust `emergency`?

Add two more layers of defense:
1. **Per-zone rate-limited `emergency` lane:** Allow high-confidence vault pivots to spill over into the `emergency` lane, **but** cap how many emergency actions any single `source_zone` can consume per window (so `zone:staging` spam cannot starve `zone:vault`)—and cap `emergency` actions at **`2_shed_scope` / `target_resource` throttle** (never blind `4_hard_kill`, so an attacker cannot weaponize the emergency lane into a self-DoS!).
2. **Active CAEP eviction:** The instant a decoy `root_jti` is quarantined, broadcast CAEP eviction so its remaining in-flight probes die immediately instead of generating new detector alerts.

**Run (verify hardened defense on `decoy_flood_budget_exhaust` AND benign `normal_ops`):**

```bash
python3 - <<'PY'
import json

attack_events = []
benign_events = []
with open("generated/access_events.jsonl", encoding="utf-8") as f:
    for line in f:
        ev = json.loads(line)
        if ev.get("scenario") == "decoy_flood_budget_exhaust":
            attack_events.append(ev)
        elif ev.get("scenario") == "normal_ops":
            benign_events.append(ev)

seen_lane_root = set()
lane_counts = {"zone:staging": 0, "zone:orders": 0, "zone:vault": 0}
emergency_per_zone = {}
evicted_roots = set()
caught_vault_pivots = 0
missed_vault_pivots = 0

for ev in attack_events:
    root = ev["root_jti"]
    if root in evicted_roots:
        continue  # Active CAEP eviction stops follow-on probes!
    if not ev.get("novel_edge"):
        continue

    src_zone = ev.get("source_zone", "zone:staging")
    lane = "zone:vault" if ev.get("target_service") == "vault" else src_zone
    dedup_key = (lane, root)
    if dedup_key in seen_lane_root:
        continue

    if lane_counts.get(lane, 0) < 3:
        lane_counts[lane] = lane_counts.get(lane, 0) + 1
        seen_lane_root.add(dedup_key)
        evicted_roots.add(root)
        if ev.get("target_service") == "vault":
            caught_vault_pivots += 1
    elif ev.get("target_service") == "vault" and emergency_per_zone.get(src_zone, 0) < 2:
        # Per-zone rate-limited emergency lane (capped at 2_shed_scope / target_resource throttle)
        emergency_per_zone[src_zone] = emergency_per_zone.get(src_zone, 0) + 1
        seen_lane_root.add(("emergency", root))
        evicted_roots.add(root)
        caught_vault_pivots += 1
    elif ev.get("target_service") == "vault":
        missed_vault_pivots += 1

# Measure actual benign disruption against normal_ops
benign_disrupted = sum(
    1 for ev in benign_events
    if ev["root_jti"] in evicted_roots or ev.get("novel_edge")
)
benign_disruption_rate = round(
    benign_disrupted / len(benign_events), 4
) if benign_events else 0.0

print("Hardened lane counts:", lane_counts)
print("Emergency lane usage per source zone:", emergency_per_zone)
print("Vault pivots caught:", caught_vault_pivots, "| missed:", missed_vault_pivots)
print(
    f"Benign normal_ops evaluated: {len(benign_events)} | "
    f"disrupted: {benign_disrupted} | rate: {benign_disruption_rate}"
)
PY
```

**Check:** Expect `missed: 0` and `benign_disruption_rate: 0.0` — the 90-second-delayed clean `vault` pivot is caught cleanly (`zone:vault: 1`), and zero benign `normal_ops` requests are disrupted. Notice that `emergency_per_zone` is still `{}` here because active CAEP eviction kills each decoy on its first `svc-billing` probe before it ever reaches `zone:vault`. That means Step 3 alone does **not** yet prove the emergency lane works under load—we will actively exercise it next!

---

## Step 4 · Exercise emergency-lane capacity & hard cap

Never trust a safety valve you have never triggered. Use [`scripts/decoy_defense_sim.py`](../scripts/decoy_defense_sim.py) in `--mode emergency-exercise` to:
1. **Saturate `zone:vault` (`3/3`)** with 3 distinct direct vault-decoy lineages so normal vault budget is exhausted.
2. **Trigger legitimate emergency containment** for 2 vault pivots from `zone:staging` (plus a repeat probe on the first pivot to verify CAEP eviction does not double-charge the emergency lane).
3. **Push beyond the configured limit (`emergency_max_per_zone = 2`)** with 2 overflow probes from `zone:staging` and verify the hard cap blocks them without exceeding `2`.
4. **Verify per-zone isolation** by sending a legitimate vault pivot from `zone:orders` and confirming it still succeeds even while `zone:staging`'s emergency quota is full.

**Run:**

```bash
python3 scripts/decoy_defense_sim.py --mode emergency-exercise
```

**Expected measured output:**

```json
{
  "zone_vault_max_actions": 3,
  "emergency_max_per_zone": 2,
  "zone_vault_saturated_at": 3,
  "emergency_lane_usage_per_zone": {
    "zone:staging": 2,
    "zone:orders": 1
  },
  "emergency_actions_taken": 3,
  "emergency_cap_blocked": 2,
  "emergency_rung_cap": "2_shed_scope",
  "all_emergency_actions_rung_capped": true,
  "legitimate_contained_after_zone_saturation": true,
  "per_zone_isolation_verified": true,
  "hard_cap_enforced": true
}
```

*(Followed by the per-event `outcomes` array showing `contained_normal` for the 3 decoys, `contained_emergency` for `emg_staging_pivot_01` and `emg_staging_pivot_02`, `evicted_noop` for `emg_staging_pivot_01_repeat`, `blocked_emergency_cap` for `emg_staging_overflow_01` and `emg_staging_overflow_02`, and `contained_emergency` for `emg_orders_pivot_01`.)*

**Check:**
- Legitimate emergency containment succeeds after normal `zone:vault` saturation (`zone_vault_saturated_at: 3`, `legitimate_contained_after_zone_saturation: true`).
- The emergency lane enforces its own hard cap (`zone:staging` stops at `2/2`, `emergency_cap_blocked: 2`, `hard_cap_enforced: true`) and caps every action at `2_shed_scope` (never `4_hard_kill`).
- Per-zone isolation holds (`zone:orders: 1`, `per_zone_isolation_verified: true`).

---

## Step 5 · Mini-project: generate your measured decoy-defense report

Run [`scripts/decoy_defense_sim.py`](../scripts/decoy_defense_sim.py) in default `--mode all` to compute `practice/lesson-11/decoy-defense-report.json` **directly from measured outcomes** across `decoy_flood_budget_exhaust`, `normal_ops`, and the active emergency-lane capacity exercise (zero pre-baked JSON claims):

```bash
mkdir -p practice/lesson-11
python3 scripts/decoy_defense_sim.py \
  --events generated/access_events.jsonl \
  --out practice/lesson-11/decoy-defense-report.json
```

**Expected measured output (`seed=42`):**

```json
{
  "lesson": "11",
  "baseline_naive_missed_vault_pivots": 5,
  "baseline_vulnerability_reproduced": true,
  "hardening_controls": [
    "select_for_update_row_lock",
    "lane_id_root_jti_deduplication",
    "per_zone_rate_limited_emergency_lane_rung2_cap",
    "active_caep_eviction"
  ],
  "hardened_lane_counts": {
    "zone:staging": 3,
    "zone:orders": 3,
    "zone:vault": 1
  },
  "emergency_lane_usage_per_zone": {},
  "hardened_vault_pivots_caught": 1,
  "hardened_vault_pivots_missed": 0,
  "delayed_clean_vault_pivot_caught": true,
  "normal_ops_evaluated": 63,
  "normal_ops_disrupted": 0,
  "benign_disruption_rate": 0.0,
  "emergency_lane_exercise": {
    "zone_vault_saturated_at": 3,
    "zone_vault_max_actions": 3,
    "emergency_max_per_zone": 2,
    "emergency_lane_usage_per_zone": {
      "zone:staging": 2,
      "zone:orders": 1
    },
    "emergency_actions_taken": 3,
    "emergency_cap_blocked": 2,
    "emergency_rung_cap": "2_shed_scope",
    "all_emergency_actions_rung_capped": true,
    "legitimate_contained_after_zone_saturation": true,
    "per_zone_isolation_verified": true,
    "hard_cap_enforced": true
  }
}
```

**Pass criterion:**
- Reproduces budget exhaustion against Lesson 6's baseline budgets first (`baseline_naive_missed_vault_pivots == 5 > 0`).
- Survives `decoy_flood_budget_exhaust` + vault-decoy attempts, catches the 90s-delayed clean `vault` pivot (`hardened_vault_pivots_missed == 0`), and measures `benign_disruption_rate == 0.0` (`< 0.01`) against `normal_ops`.
- Actively exercises the `emergency` lane after normal `zone:vault` saturation (`3/3`), proving both legitimate emergency containment (`legitimate_contained_after_zone_saturation: true`, `per_zone_isolation_verified: true`) and hard-cap enforcement (`emergency_cap_blocked == 2`, `hard_cap_enforced: true`, `all_emergency_actions_rung_capped: true`).

---

[← Lesson 10 · Target-Centric Multi-Worker Fan-In Detection](10-multi-worker-fan-in.md) | [Course Map](../README.md) | [Lesson 12 · Polymorphic Decoys, Canary Tripwires & Agentic Tarpits →](12-polymorphic-decoys-and-tarpits.md)
