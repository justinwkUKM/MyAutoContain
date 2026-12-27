# 3. Detect Lateral Pivots & Rogue Agent Loops

Moderate · Core Track · [MyAutoContain learning project](../README.md)

**Goal** — Write a deterministic Python detector that catches two distinct machine-speed threats—an **ARTEX** (*Autonomous Red-Team Exploration*) lateral pivot (`artex_burst_pivot`) and an authorized runaway internal agent (`rogue_internal_agent_loop`)—while producing **`0` false positives** on `normal_ops` and `noisy_deploy_retry_storm`.

---

## What you need

- Completed [Lesson 2](02-trust-edges-and-deploy-context.md) with `generated/*.jsonl` (`seed=42`) present
- Python 3.12+ virtual environment activated (`source .venv/bin/activate`)

---

## Before you start · The big picture

In Lesson 2, you saw how a directed trust-edge baseline stops a noisy deployment from triggering a false alarm. Now let's look at **two very different ways an automated threat moves inside Vela Fulfillment**:

1. **Lateral Pivot (`artex_burst_pivot`):** An attacker hijacks `staging-worker`, chains **3 delegated smart badges** (`depth >= 3` via RFC 8693), and crosses a **novel trust edge** (`novel_edge = true`) into `svc-billing` and `/vault/secrets/*` in 45 seconds.
2. **Rogue Internal Agent Loop (`rogue_internal_agent_loop`):** An authorized automation bot (`agent-refund-bot`) already has legitimate access to `billing:admin` and `vault:read`, so its edges are **not** novel—yet a prompt injection or logic loop causes it to hammer high-privilege endpoints **40× in rapid succession** on a single lineage (`root_jti`).

```mermaid
flowchart TD
    E["access_events + token_lineages + deployments"] --> C1{"Novel edge AND\ndelegation depth >= 2?"}
    C1 -- "Yes (no matching deploy)" --> F1["ALERT: lateral_pivot\n(artex_burst_pivot)"]
    C1 -- "No" --> C2{"Sensitive scope burst\n(>=20 calls / root_jti)?"}
    C2 -- "Yes (non-deploy)" --> F2["ALERT: rogue_agent_loop\n(rogue_internal_agent_loop)"]
    C2 -- "No" --> OK["ALLOW / IGNORE\n(normal_ops & noisy_deploy_retry_storm)"]
```

Notice the discipline: every rule is **deterministic, explainable, and tied to a specific `root_jti`**. No black-box guessing, and no blanket volume triggers that would punish `svc-billing` for retrying a broken deploy.

---

## Step 1 · Inspect the two threat signatures in `generated/access_events.jsonl`

Before writing detector code, inspect how `artex_burst_pivot` and `rogue_internal_agent_loop` actually look in the `seed=42` dataset:

```bash
python3 - <<'PY'
import json
from collections import Counter, defaultdict

with open("generated/token_lineages.jsonl") as f:
    depth_by_jti = {r["jti"]: r["depth"] for r in map(json.loads, f)}

by_root = defaultdict(list)
with open("generated/access_events.jsonl") as f:
    for line in f:
        ev = json.loads(line)
        by_root[ev["root_jti"]].append(ev)

print("Top root_jti lineages by novel edges or high-privilege scope velocity:")
core = [(k,v) for k,v in by_root.items() if v[0]["identity_id"].split("/")[-1] in {"staging-worker","agent-refund-bot","svc-billing","svc-orders"}]
for root_jti, evs in sorted(core, key=lambda kv: (-sum(1 for e in kv[1] if e["novel_edge"]), -len(kv[1])))[:8]:
    ident = evs[0]["identity_id"]
    max_depth = max(depth_by_jti.get(e["jti"], 1) for e in evs)
    novel = sum(1 for e in evs if e["novel_edge"])
    sens = sum(1 for e in evs if e["required_scope"] in ("billing:admin", "vault:read", "vault:write"))
    errs = sum(1 for e in evs if e["status_code"] >= 500)
    print(f"  root_jti={root_jti:28s} id={ident.split('/')[-1]:18s} total={len(evs):3d} max_depth={max_depth} novel={novel:2d} sens={sens:2d} 5xx={errs:3d}")
PY
```

**Check:** Look at the columns side by side:
- `staging-worker` stands out with `max_depth = 3` and `novel > 0`.
- `agent-refund-bot` stands out with `sens >= 20` high-privilege (`billing:admin` / `vault:read`) calls on a single `root_jti` (`max_depth = 1`, `novel = 0`).
- `svc-billing` (during `noisy_deploy_retry_storm`) has high `5xx` errors, `novel = 0`, `max_depth = 1`, and is covered by a deployment record—not a sensitive-scope runaway loop.

---

## Step 2 · Predict your detector's verdicts

**Predict before running the script:**
1. If Rule A triggers when `novel_edge_count >= 1 AND max_depth >= 2`, will it catch `artex_burst_pivot`? Will it falsely fire on `noisy_deploy_retry_storm`?
2. If Rule B triggers when a single `root_jti` makes `>= 20` calls requiring sensitive scopes (`billing:admin` or `vault:read`) outside a scheduled rotation window, will it catch `rogue_internal_agent_loop`? Will it falsely fire on `svc-billing`'s scheduled `vault/rotate`?

---

## Step 3 · Run the deterministic Python detector and save your report

Run the detector below on `generated/` and write the structured output to `practice/lesson-03/detector-report.json`:

```bash
mkdir -p practice/lesson-03
python3 - <<'PY'
import json
from collections import defaultdict

with open("generated/token_lineages.jsonl") as f:
    lineages = {r["jti"]: r for r in map(json.loads, f)}

with open("generated/identities.jsonl") as f:
    identities = {r["identity_id"]: r for r in map(json.loads, f)}

with open("generated/deployments.jsonl") as f:
    deployments = [json.loads(line) for line in f]

def scheduled(ev):
    return any(d["service"]==ev["identity_id"].split("/")[-1]
               and d["started_at"]<=ev["ts"]<=d["ended_at"]
               and ev["target_service"]+":"+ev["target_resource"] in d["expected_targets"]
               for d in deployments)

by_root = defaultdict(list)
with open("generated/access_events.jsonl") as f:
    for line in f:
        ev = json.loads(line)
        by_root[ev["root_jti"]].append(ev)

SENSITIVE_SCOPES = {"billing:admin", "vault:read", "vault:write"}
detections = []

for root_jti, evs in sorted(by_root.items()):
    ident_id = evs[0]["identity_id"]
    service_name = ident_id.split("/")[-1]
    max_depth = max(lineages.get(e["jti"], {}).get("depth", 1) for e in evs)
    novel_events = [e for e in evs if e["novel_edge"]]
    sens_events = [e for e in evs if e["required_scope"] in SENSITIVE_SCOPES and not scheduled(e)]

    reasons = []
    if len(novel_events) >= 1 and max_depth >= 2:
        reasons.append("lateral_pivot_novel_edge_and_depth")
    if len(sens_events) >= 20 and not identities.get(ident_id, {}).get("critical_tier", False):
        reasons.append("rogue_agent_sensitive_velocity")

    if reasons:
        detections.append({
            "root_jti": root_jti,
            "identity_id": ident_id,
            "service": service_name,
            "reasons": reasons,
            "max_depth": max_depth,
            "novel_edge_count": len(novel_events),
            "sensitive_call_count": len(sens_events),
        })

report = {
    "seed": 42,
    "detections_count": len(detections),
    "detections": detections,
    "false_positives_on_billing_or_orders": [
        d for d in detections if d["service"] in ("svc-billing", "svc-orders")
    ],
}

with open("practice/lesson-03/detector-report.json", "w") as f:
    json.dump(report, f, indent=2)

print(json.dumps(report, indent=2))
PY
```

**Expected output:**
- `staging-worker` is flagged with `"lateral_pivot_novel_edge_and_depth"` (`max_depth = 3`).
- `agent-refund-bot` is flagged with `"rogue_agent_sensitive_velocity"` (`sensitive_call_count >= 20`).
- `false_positives_on_billing_or_orders` is **`[]`** (zero false positives on `normal_ops` and `noisy_deploy_retry_storm`).

---

## Step 4 · Mini-project & self-check

Inspect `practice/lesson-03/detector-report.json` and verify that:
1. Both `artex_burst_pivot` (`staging-worker`) and `rogue_internal_agent_loop` (`agent-refund-bot`) appear in `detections` with clear, auditable evidence counts.
2. Neither `svc-billing` (`noisy_deploy_retry_storm`) nor `svc-orders` (`normal_ops`) appears in `detections`.

> **Pass:** Flags both `artex_burst_pivot` and `rogue_internal_agent_loop` with `0` false positives on `noisy_deploy_retry_storm` and `normal_ops`.

### Quick self-check

1. Why did Rule A require **both** `novel_edge >= 1` and `max_depth >= 2` instead of alerting on `depth >= 2` alone?
2. Why didn't `novel_edge` catch `agent-refund-bot`?
3. What kind of attack could still slip past per-`root_jti` rules like Rule A and Rule B?

<details>
<summary>Check your answers</summary>

1. Legitimate microservices can delegate tokens (`depth = 2`) along known baseline edges. Combining delegation depth with an unseen trust edge isolates unauthorized lateral pivoting.
2. `agent-refund-bot` is an authorized internal agent calling endpoints already in its baseline—its threat is abnormal high-privilege velocity, not a new corridor.
3. A distributed multi-worker slow drip where 50 different identities each send only 1–2 probes (`depth = 1`, low velocity per `root_jti`) against the same target resource—which you will solve in [Lesson 10](10-multi-worker-fan-in.md)!

</details>

<details>
<summary>Second-pass build spec (architecture note)</summary>

This detector runs offline. An operator can attach the findings as `reason_evidence` when proposing a containment action in Lesson 9A.

</details>

---

[← Lesson 2: Map Normal Trust Edges & Deployment Context](02-trust-edges-and-deploy-context.md) · [Course Map](../README.md) · [Next: Lesson 4 — Degrade-Before-Kill Ladder & Blast-Radius Replay →](04-degrade-before-kill-ladder.md)
