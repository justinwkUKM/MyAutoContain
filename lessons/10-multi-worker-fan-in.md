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

**Expected output (`seed=42`):**

```text
TARGET RESOURCE                        BASELINE OBSERVED  NOVEL_IDS FAN_IN_ALERT
/billing/charge                               1        1          0 False
/orders/list                                  1        1          0 False
/vault/rotate/billing-signing-key             1        1          0 False
/vault/secrets/customer-export                0       50         25 True
```

*(On `seed=42`, `NOVEL_IDS` is `25`—the 25 odd-numbered workers lacking `vault:export_read`—while `OBSERVED` catches all `50` distinct identities, including the `25` even-numbered allowed-scope probes.)*

**Why this matters:**
- `/vault/rotate/billing-signing-key` (`svc-billing → vault` scheduled rotation) has `BASELINE = 1` and `OBSERVED = 1` → **`0` false positives**.
- `/vault/secrets/customer-export` jumps from baseline `0` to `50` distinct identities (`25` novel-edge + `25` allowed-scope) → **immediate fan-in alert** even though no single worker tripped a per-identity threshold.

---

## Step 3 · Offline exercise & proposed live-mesh extension: `target_resource` containment

> **Scope note (Offline Exercise & Proposed Extension):** The live Lesson 9A `control-plane` API and `pep-gateway` currently enforce **lineage and identity** actions (`1_observe`, `2_shed_scope`, `3_quarantine_lineage`, `4_hard_kill`) and **do not yet enforce `target_type = 'target_resource'` actions at runtime**. Treat this step as an offline schema/design exercise and a proposed live-mesh extension.

When 50 ephemeral workers swarm one secret, quarantining 50 individual `root_jti`s one by one is a losing game—the attacker just spawns Worker #51. Instead, model a single **`target_type = 'target_resource'`** containment action (`2_shed_scope` / resource throttle + step-up verification) protecting `/vault/secrets/customer-export`, while leaving `svc-billing`'s `/vault/rotate/billing-signing-key` untouched.

**Run (PostgreSQL schema check — offline exercise):**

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

Compute `practice/lesson-10/target-drip-report.json` **directly from the measured `generated/access_events.jsonl` results** (no hardcoded numbers):

```bash
mkdir -p practice/lesson-10
python3 - <<'PY'
import json
from collections import defaultdict
from pathlib import Path

baseline_ids = defaultdict(set)
observed_ids = defaultdict(set)
novel_ids = defaultdict(set)
allowed_scope_ids = defaultdict(set)

with open("generated/access_events.jsonl", encoding="utf-8") as f:
    for line in f:
        ev = json.loads(line)
        sc = ev.get("scenario")
        res = ev["target_resource"]
        if sc == "normal_ops":
            baseline_ids[res].add(ev["identity_id"])
            observed_ids[res].add(ev["identity_id"])
        elif sc == "multi_worker_slow_drip":
            observed_ids[res].add(ev["identity_id"])
            if ev.get("novel_edge"):
                novel_ids[res].add(ev["identity_id"])
            else:
                allowed_scope_ids[res].add(ev["identity_id"])

target = "/vault/secrets/customer-export"
baseline_count = len(baseline_ids[target])
observed_count = len(observed_ids[target])
novel_count = len(novel_ids[target])
allowed_scope_count = len(allowed_scope_ids[target])
fan_in_alert = observed_count >= max(3, baseline_count * 3)

rotation_fps = sum(
    1
    for res in baseline_ids
    if res.startswith("/vault/rotate")
    and len(observed_ids[res]) >= max(3, len(baseline_ids[res]) * 3)
)

report = {
    "lesson": "10",
    "target_resource": target,
    "baseline_distinct_identities": baseline_count,
    "observed_distinct_identities": observed_count,
    "novel_edge_distinct_identities": novel_count,
    "allowed_scope_distinct_identities": allowed_scope_count,
    "fan_in_alert": fan_in_alert,
    "caught_allowed_scope_probes": fan_in_alert and allowed_scope_count > 0,
    "emitted_action": {
        "enforcement_status": "offline_proposed_extension",
        "target_type": "target_resource",
        "target_id": target,
        "rung": "2_shed_scope",
        "budget_lane": "zone:vault",
    }
    if fan_in_alert
    else None,
    "billing_vault_rotation_false_positives": rotation_fps,
}

out = Path("practice/lesson-10/target-drip-report.json")
out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
print(out.read_text(encoding="utf-8"))
PY
```

**Pass criterion:**
- Detects the 50-worker `multi_worker_slow_drip` fan-in (including probes using an existing allowed scope) via `(target_resource, COUNT(DISTINCT identity_id))` vs. fan-in baseline.
- Emits a proposed `target_type='target_resource'` throttle/step-up action record in the offline report.
- Produces **`0` false positives** on scheduled `svc-billing → vault` rotation.

---

[← Lesson 8 · Simulate Bounded Containment](08-bounded-containment-simulation.md) | [Course Map](../README.md) | [Lesson 11 · Defeating Decoy Saturation & Emergency-Lane Abuse →](11-decoy-saturation-defense.md)
