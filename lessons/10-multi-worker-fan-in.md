# 10. Target-Centric Multi-Worker Fan-In Detection

Advanced · Advanced Local Track · Local Python + PostgreSQL 17 · [MyAutoContain learning project](../README.md)

**Goal** — Detect a slow, distributed 50-worker crawl (`multi_worker_slow_drip`) against `/vault/secrets/customer-export`—including probes that reuse an existing allowed scope—and issue a `target_resource` throttle with `0` false positives on scheduled `svc-billing → vault` rotation.

---

## Before you start · The big picture

Remember the "Change one thing" question from the opening puzzle in [`README.md`](../README.md)?

> *What if 50 different workers each send just 1 probe to `/vault/secrets/customer-export` over 40 minutes?*

Think of **Vela Fulfillment's** vault room. In Lesson 3, catching a single frantic intruder (`staging-worker` chaining 3 badges in 45 seconds) was easy because *one* badge left a loud trail. Now imagine an **Autonomous Offensive Framework (AOF)** that recruits **50 separate temporary couriers**. Each courier walks past the vault door once, peeks inside for half a second, and leaves—some using an unusual path (`novel_edge = true`), others sneaking in under a routine allowed scope (`novel_edge = false`).

If your detector only groups events **by `identity_id` or `root_jti`**, every single courier looks completely boring (`1–2` requests in 40 minutes!). To catch a swarm, you must flip the camera around and watch **the vault door itself**:

- **Per-identity view:** `staging-ephemeral-17` made 1 request → looks harmless.
- **Target-centric fan-in view:** `/vault/secrets/customer-export` normally sees **1 distinct identity** per hour (`svc-billing` during scheduled rotation), and suddenly **50 distinct identities** just touched it!

```mermaid
flowchart LR
    W1["AOF Worker 1 (1 probe)"] --> Target["/vault/secrets/customer-export"]
    W2["AOF Worker 2 (1 probe)"] --> Target
    W50["AOF Worker 50 (1 probe)"] --> Target
    Target --> Agg["Fan-In Detector: COUNT(DISTINCT identity_id) vs. Baseline"]
    Agg -->|"Fan-in spike (50 vs. baseline 1)"| Action["target_type='target_resource' Throttle / Step-Up"]
    Billing["svc-billing (scheduled rotation, 1 identity)"] -->|"Matches baseline (0 FPs)"| Allow["Allowed normally"]
```

---

## What you need

- **Python 3.12+** and your local **PostgreSQL 17** container from the Core Track (no cloud account required)
- Synthetic telemetry generated with `python3 scripts/generate_telemetry.py --seed 42 --out-dir generated`
- Save your lab output in `practice/lesson-10/`

---

## Step 1 · Generate telemetry and inspect `multi_worker_slow_drip`

First, generate the deterministic `seed=42` dataset (if you have not already) and count how many requests each individual worker in `multi_worker_slow_drip` sends.

**Predict:** If you group `multi_worker_slow_drip` events by `identity_id`, will any single worker exceed 5 requests? *(No — each of the 50 ephemeral AOF workers sends only 1–2 probes over 40 minutes, deliberately staying below per-identity velocity thresholds.)*

**Run:**

```bash
python3 scripts/generate_telemetry.py --seed 42 --out-dir generated

python3 - <<'PY'
import json
from collections import Counter

per_id = Counter()
novel_split = Counter()
with open("generated/access_events.jsonl") as f:
    for line in f:
        ev = json.loads(line)
        if ev.get("scenario") == "multi_worker_slow_drip":
            per_id[ev["identity_id"]] += 1
            novel_split[bool(ev["novel_edge"])] += 1

print("Distinct identities in slow drip:", len(per_id))
print("Max probes by any single identity:", max(per_id.values()) if per_id else 0)
print("Novel edge breakdown (True/False):", dict(novel_split))
PY
```

**Check:**
- Expect ~50 distinct identities, each with only `1–2` probes.
- Notice that `novel_edge` includes **both** `True` and `False` rows—meaning a rule that *only* counts `novel_edge = true` would miss the allowed-scope probes!

---

## Step 2 · Compute target-centric fan-in vs. baseline

Now flip the aggregation from `GROUP BY identity_id` to `GROUP BY target_resource`. Compare every target resource's live **`COUNT(DISTINCT identity_id)`** against its normal baseline fan-in from `normal_ops` (and check `novel_edge` count alongside it).

**Run (pure-Python or PostgreSQL query):**

```bash
python3 - <<'PY'
import json
from collections import defaultdict

baseline_ids = defaultdict(set)
observed_ids = defaultdict(set)
novel_ids = defaultdict(set)

with open("generated/access_events.jsonl") as f:
    for line in f:
        ev = json.loads(line)
        res = ev["target_resource"]
        if ev.get("scenario") == "normal_ops":
            baseline_ids[res].add(ev["identity_id"])
        if ev.get("scenario") in ("normal_ops", "multi_worker_slow_drip"):
            observed_ids[res].add(ev["identity_id"])
            if ev.get("novel_edge"):
                novel_ids[res].add(ev["identity_id"])

print(f"{'TARGET RESOURCE':<38} {'BASELINE':>8} {'OBSERVED':>8} {'NOVEL_IDS':>10} {'FAN_IN_ALERT'}")
for res in sorted(observed_ids):
    b = len(baseline_ids[res])
    o = len(observed_ids[res])
    n = len(novel_ids[res])
    # Trigger when distinct callers exceed max(3, baseline * 3)
    alert = o >= max(3, b * 3)
    print(f"{res:<38} {b:>8} {o:>8} {n:>10} {alert}")
PY
```

**Expected output (similar to):**

```text
TARGET RESOURCE                        BASELINE OBSERVED  NOVEL_IDS FAN_IN_ALERT
/orders/items                                 2        2          0 False
/vault/rotate                                 1        1          0 False
/vault/secrets/customer-export                0       50         35 True
```

*(Exact `NOVEL_IDS` count depends on the deterministic `seed=42` split, while `OBSERVED` catches all 50 distinct identities—both novel-edge and allowed-scope probes.)*

**Why this matters:**
- `/vault/rotate` (`svc-billing → vault` scheduled rotation) has `BASELINE = 1` and `OBSERVED = 1` → **`0` false positives**.
- `/vault/secrets/customer-export` jumps from baseline `0` (or `1`) to `50` distinct identities → **immediate fan-in alert** even though no single worker tripped a per-identity threshold.

---

## Step 3 · Emit a `target_resource` containment action (instead of chasing 50 disposable IDs)

When 50 ephemeral workers swarm one secret, quarantining 50 individual `root_jti`s one by one is a losing game—the attacker just spawns Worker #51. Instead, emit a single **`target_type = 'target_resource'`** containment action (`2_shed_scope` / resource throttle + step-up verification) protecting `/vault/secrets/customer-export`, while leaving `svc-billing`'s `/vault/rotate` untouched.

**Run (PostgreSQL schema check):**

```sql
-- Example containment_actions row emitted by your target-centric detector
INSERT INTO containment_actions (
    action_id, incident_id, target_type, target_id, rung, mode,
    shed_scopes, budget_lane, reason_evidence, ttl_seconds, expires_at,
    state_hash, status
) VALUES (
    'act-l10-fanin-01',
    'inc-l10-slow-drip',
    'target_resource',
    '/vault/secrets/customer-export',
    '2_shed_scope',
    'enforce',
    ARRAY['vault:export'],
    'zone:vault',
    '{"distinct_identities": 50, "baseline_fan_in": 1, "includes_allowed_scope_probes": true}'::jsonb,
    900,
    now() + interval '900 seconds',
    'sha256:target-fanin-state',
    'active'
);
```

**Check:** Notice how `target_type = 'target_resource'` protects the secret with **1 blast-budget unit** instead of burning 50 actions across disposable workers!

---

## Step 4 · Mini-project: generate your target-drip detection report

Save your verified fan-in detection summary to `practice/lesson-10/target-drip-report.json`:

```bash
mkdir -p practice/lesson-10
cat <<'JSON' > practice/lesson-10/target-drip-report.json
{
  "lesson": "10",
  "target_resource": "/vault/secrets/customer-export",
  "baseline_distinct_identities": 0,
  "observed_distinct_identities": 50,
  "caught_allowed_scope_probes": true,
  "emitted_action": {
    "target_type": "target_resource",
    "target_id": "/vault/secrets/customer-export",
    "rung": "2_shed_scope",
    "budget_lane": "zone:vault"
  },
  "billing_vault_rotation_false_positives": 0
}
JSON
```

**Pass criterion:**
- Detects the 50-worker `multi_worker_slow_drip` fan-in (including probes using an existing allowed scope) via `(target_resource, COUNT(DISTINCT identity_id))` vs. fan-in baseline.
- Emits a `target_type='target_resource'` throttle/step-up action.
- Produces **`0` false positives** on scheduled `svc-billing → vault` rotation.

---

[← Lesson 8 · Simulate Bounded Containment](08-bounded-containment-simulation.md) | [Course Map](../README.md) | [Lesson 11 · Defeating Decoy Saturation & Emergency-Lane Abuse →](11-decoy-saturation-defense.md)
