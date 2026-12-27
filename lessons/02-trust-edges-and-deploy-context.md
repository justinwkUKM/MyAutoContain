# 2. Map Normal Trust Edges & Deployment Context

Easy · Core Track · [MyAutoContain learning project](../README.md)

**Goal** — Build a directed **`identity → (target_service, target_resource, required_scope)`** trust graph from Vela Fulfillment telemetry, join it with `generated/deployments.jsonl`, and prove why trust-edge baselines ignore a noisy deployment retry storm (`noisy_deploy_retry_storm`) that would fool a simple volume alert.

---

## What you need

- Completed [Lesson 1](01-credential-lineage.md) with `myautocontain-db` running on `127.0.0.1:55432` and `seed=42` loaded
- `generated/deployments.jsonl` and `generated/access_events.jsonl` present (from `python3 scripts/generate_telemetry.py --seed 42 --out-dir generated`)
- Python 3.12+ virtual environment activated (`source .venv/bin/activate`)

---

## Before you start · The big picture

In perimeter web security, you often count how many requests arrived in ten minutes. Inside an internal service mesh, **raw request volume is a trap**. When `svc-billing` rolls out a buggy release at 02:15 UTC, it can fire **4× its normal requests** with dozens of `502` errors—all while talking strictly to its ordinary neighbors (`svc-orders` and `vault/rotate`). Meanwhile, a compromised `staging-worker` might send only **9 requests**—yet touch `/vault/secrets/*` for the first time in history.

Think of Vela Fulfillment's **Corridor Map & Shift Schedule**:
- **Directed Trust Edges (`identity → target_resource`):** Which rooms does each badge normally enter, and with which scopes?
- **Deployment Schedule (`deployments.jsonl`):** Which services just had a planned software rollout or scheduled secret rotation?

```mermaid
flowchart LR
    E["access_events\n(identity → target_resource + scope)"] --> G["Directed Trust Graph\n(baseline_targets & allowed_scopes)"]
    D["deployments.jsonl\n(recent deploys & rotations)"] --> J["Context Join"]
    G --> J
    J --> N["noisy_deploy_retry_storm\n0 novel edges + deploy match → IGNORE"]
    J --> P["artex_burst_pivot\nnovel edge /vault/secrets/* → FLAG"]
```

Notice we are **not** using volume spike windows here. We answer Core Question #1 directly: **Did this identity cross a trust boundary it has never crossed before?**

---

## Step 1 · Inspect Vela Fulfillment's declared baseline targets

Query the `identities` table in PostgreSQL to see each workload's declared `blast_zone`, `critical_tier`, `allowed_scopes`, and `baseline_targets`:

```bash
docker exec -i myautocontain-db psql -U postgres -d myautocontain <<'SQL'
SELECT identity_id, blast_zone, critical_tier, allowed_scopes, baseline_targets
FROM identities
ORDER BY critical_tier DESC, identity_id ASC
LIMIT 12;
SQL
```

**Check:** Notice `svc-billing` has `critical_tier = t` (true) and baseline targets that include `svc-orders` and `vault/rotate`, whereas `staging-worker` has `critical_tier = f` and only `svc-orders` as a normal target.

---

## Step 2 · Compare novel edges vs. 5xx error bursts across workloads

**Predict before running the SQL:** Between `svc-billing` (during `noisy_deploy_retry_storm`) and `staging-worker` (during `artex_burst_pivot`), which one will have **more total 5xx errors**, and which one will have **novel trust edges (`novel_edge = true`)**?

Run this aggregation query against `access_events`:

```bash
docker exec -i myautocontain-db psql -U postgres -d myautocontain <<'SQL'
SELECT
    identity_id,
    count(*) AS total_events,
    count(*) FILTER (WHERE status_code >= 500) AS errors_5xx,
    count(*) FILTER (WHERE novel_edge) AS novel_edge_events,
    array_agg(DISTINCT target_resource) FILTER (WHERE novel_edge) AS novel_targets
FROM access_events
WHERE identity_id LIKE '%svc-billing%'
   OR identity_id LIKE '%staging-worker%'
   OR identity_id LIKE '%svc-orders%'
GROUP BY identity_id
ORDER BY novel_edge_events DESC, errors_5xx DESC;
SQL
```

**Expected pattern:**
- `svc-billing` shows a large spike in `errors_5xx` (from `noisy_deploy_retry_storm`), yet **`0` novel-edge events**.
- `staging-worker` has far fewer total events, yet **multiple `novel_edge_events`** hitting `/vault/secrets/*` (and/or `svc-billing`).

---

## Step 3 · Join `access_events` with `deployments.jsonl` in Python

A trust-edge baseline becomes even sharper when you join it with deployment records. Run this script to load `generated/deployments.jsonl`, build the empirical directed trust graph from `normal_ops`, and classify every workload's burst behavior:

```bash
mkdir -p practice/lesson-02
python3 - <<'PY'
import json
from collections import defaultdict
from datetime import datetime

with open("generated/deployments.jsonl") as f:
    deployments = [json.loads(line) for line in f]

print("Recorded deployments / scheduled rotations:")
for d in deployments:
    print(f"  - {d}")

# Build directed trust graph from identities + check events
with open("generated/identities.jsonl") as f:
    identities = {r["identity_id"]: r for r in map(json.loads, f)}

baseline = defaultdict(set)
with open("generated/access_events.jsonl") as f:
    for event in map(json.loads,f):
        if event["scenario"]=="normal_ops":
            baseline[event["identity_id"]].add((event["target_service"],event["target_resource"]))
for iid, identity in identities.items():
    for target in identity["baseline_targets"]:
        service,path = target.split(":",1)
        baseline[iid].add((service,path))
covered_errors = defaultdict(int)
novel_by_identity = defaultdict(set)
errors_by_identity = defaultdict(int)
total_by_identity = defaultdict(int)

with open("generated/access_events.jsonl") as f:
    for line in f:
        ev = json.loads(line)
        iid = ev["identity_id"]
        total_by_identity[iid] += 1
        if ev["status_code"] >= 500:
            errors_by_identity[iid] += 1
            if any(d["service"]==iid.split("/")[-1] and d["started_at"]<=ev["ts"]<=d["ended_at"]
                   and ev["target_service"]+":"+ev["target_resource"] in d["expected_targets"] for d in deployments):
                covered_errors[iid]+=1
        if (ev["target_service"],ev["target_resource"]) not in baseline[iid]:
            novel_by_identity[iid].add((ev["target_service"], ev["target_resource"], ev["required_scope"]))

print("\nTrust-Edge Summary (selected core workloads):")
for iid in sorted(identities):
    if any(k in iid for k in ("svc-orders", "svc-billing", "staging-worker")):
        print(f"  {iid} deployment-covered errors={covered_errors[iid]}")
        print(f"    total={total_by_identity[iid]}  5xx={errors_by_identity[iid]}  novel_edges={len(novel_by_identity[iid])}")
        for edge in sorted(novel_by_identity[iid]):
            print(f"      NOVEL -> service={edge[0]} resource={edge[1]} scope={edge[2]}")
PY
```

**Check:** Confirm that:
1. `svc-billing` has a matching deploy/rotation entry in `deployments.jsonl` and **`0` novel edges**—so the noisy retry storm produces **0 false positives**.
2. `staging-worker` has **no** deploy record authorizing `/vault/secrets/*` and clearly exhibits novel directed edges.

---

## Step 4 · Mini-project & self-check

Create `practice/lesson-02/trust-graph-baseline.md` recording:
1. The directed baseline edges (`identity → target_service / target_resource`) observed for `svc-orders`, `svc-billing`, and `staging-worker` during `normal_ops`.
2. The exact deployment/rotation records from `generated/deployments.jsonl` that explain `svc-billing`'s error burst and scheduled vault rotation.
3. A 2-sentence explanation of why a directed trust-edge graph avoids self-DoS on `noisy_deploy_retry_storm`.

> **Pass:** Baseline graph captures `normal_ops` edges with `0` false positives on `noisy_deploy_retry_storm` when joined with `deployments.jsonl`.

### Quick self-check

1. Why did `svc-billing`'s 4× request burst with `502` errors produce `0` novel-edge alerts?
2. What two pieces of data do you join to distinguish a legitimate scheduled `vault/rotate` call from an attacker probing `/vault/secrets/*`?
3. If an identity uses an *already allowed* target resource, could an attacker still abuse it? (Hint: think about Lesson 3's rogue agent loop and Lesson 10's 50-worker fan-in!)

<details>
<summary>Check your answers</summary>

1. Because every retry stayed on `svc-billing`'s existing baseline trust edges (`svc-orders`, `vault/rotate`) and matched a recorded rollout in `deployments.jsonl`.
2. The identity's declared `baseline_targets` / `allowed_scopes` and the scheduled event record in `deployments.jsonl`.
3. Yes! Trust-edge baselines catch lateral movement to *new* targets, which is why Lesson 3 adds authorized-lineage velocity detection (`rogue_internal_agent_loop`) and Lesson 10 adds target-centric fan-in detection.

</details>

<details>
<summary>Optional GCP Production Mapping (VPC-SC Dry-Run & Cloud Deploy Context)</summary>

- **Verified GCP Primitives:** **VPC Service Controls (VPC-SC) Dry-Run Perimeters** (`accesscontextmanager.googleapis.com`) log perimeter boundary crossings without blocking traffic, **Cloud Audit Logs (Data Access)** record `principalEmail → resourceName` edges, and **Cloud Deploy** emits Pub/Sub rollout events you can join against error bursts.
- **Honest Boundary:** VPC-SC requires a **GCP Organization** (personal Gmail accounts without a Workspace/Cloud Identity org cannot create Access Context Manager policies).
- **Solo-Account Fallback:** Deploy Cloud Run services with `--ingress=internal`, enforce least-privilege IAM `roles/run.invoker` bindings per caller service account, and enable Data Access Audit Logs to build the exact same directed trust-edge baseline inside a single personal project.

</details>

<details>
<summary>Second-pass build spec (architecture note)</summary>

In Lesson 9A each gateway caches declared scope and target baselines and records request outcomes in `access_events`. Joining deployment windows is an offline analysis step.

</details>

---

[← Lesson 1: Mint & Trace a Credential Lineage](01-credential-lineage.md) · [Course Map](../README.md) · [Next: Lesson 3 — Detect Lateral Pivots & Rogue Agent Loops →](03-detect-lateral-pivots.md)
