# 12. Polymorphic Decoys, Canary Tripwires & Agentic Tarpits

Advanced · Advanced Local Track (`scripts/decoy_vault.py`, zero Docker Compose required) · [MyAutoContain learning project](../README.md)

**Goal** — Turn the tables on autonomous pivot agents by transparently diverting quarantined non-critical lineages into a polymorphic decoy vault stocked with format-identical watermarked canary credentials and a bounded async tarpit—catching cross-worker collusion when a second agent replays the canary.

---

## Before you start · The big picture

Think about what happens when you return an instant `403 Forbidden` to an autonomous red-team agent (**ARTEX**): it detects the block in **20 milliseconds**, drops that badge, and immediately pivots to a fresh stolen worker. A cheap `403` costs the attacker almost nothing.

Now imagine **Vela Fulfillment's** security team building a **decoy staging room stocked with serialized fake med-crates**:
- When a confirmed intruder (`3_quarantine_lineage`, `mode='decoy_divert'`) tries to enter `vault`, the hallway quietly routes them into the decoy room instead of slamming the door.
- Every intruder sees a slightly different room layout and realistic fake crate labels (**polymorphic**), yet if the *same* intruder opens the same crate twice, the label stays consistent (**intra-session state consistency**).
- Every fake crate contains a **format-identical watermarked canary key** (`vela_sk_live_<base64url>` — no obvious `cnry_` giveaway!). It unlocks **nothing** in real production, yet the instant a *second* courier (Worker B) tries to scan that key anywhere in the warehouse from their shared knowledge graph, the pre-JWT tripwire fires and links Worker B straight back to Worker A!
- Meanwhile, each drawer in the decoy room opens a little slower (**bounded async tarpit**), wasting the attacker's steps and wall-clock time while strict slot and memory caps protect your server from being DoS'd.

This maps directly to **MITRE D3FEND** (`D3-DE` Decoy Environment, `D3-DO` Decoy Object, `D3-DUC` Decoy User Credential) and **MITRE Engage**.

```mermaid
flowchart LR
    AttackerA["Worker A (Quarantined root_jti)"] -->|"mode=decoy_divert"| PEP["pep-gateway (Pre-JWT Canary Tripwire)"]
    PEP -->|"Opaque World-Pack + Seed (zero DB access)"| Decoy["scripts/decoy_vault.py (Bounded Async Tarpit + LRU)"]
    CP["control-plane"] -->|"<=1 LLM call / root_jti (or HMAC fallback)"| Decoy
    CP -->|"HMAC hash only (never plaintext)"| DB[("decoy_canaries")]
    Decoy -->|"Watermarked vela_sk_live_<b64url>"| AttackerA
    AttackerA -.->|"Shared Knowledge Graph"| AttackerB["Worker B (Different root_jti)"]
    AttackerB -->|"Replays canary"| PEP
    PEP -->|"Pre-JWT Tripwire -> Collusion Linked!"| CP
```

---

## What you need

- **Python 3.12+** (zero Docker Compose required — [`scripts/decoy_vault.py`](../scripts/decoy_vault.py) runs standalone as a single-instance local `asyncio` server!)
- Optional: local **Ollama** if you want to test Tier 2 live LLM World-Pack generation (by default, the lab uses a deterministic scripted mock LLM and automatic Tier 1 HMAC fallback so everything runs free and offline in `<5s`)
- Save your lab output in `practice/lesson-12/`

---

## Step 1 · Understand the Hybrid Polymorphic Engine ("LLM-Crafted Once, Deterministically Served")

Why not call an LLM on every HTTP request? Because that would be slow, expensive, inconsistent between requests, and vulnerable to prompt-injection fingerprinting!

Instead, `MyAutoContain` uses a **two-tier Hybrid Polymorphic Engine**:

| Tier | How it works | Safety & Cost Guardrails |
| --- | --- | --- |
| **Tier 2 (Optional Bounded LLM)** | At diversion time, `control-plane` makes **at most 1 LLM call per `root_jti`** using *only* sanitized service-category metadata (e.g., `"medical fulfillment vault"`), returning a strict JSON **Decoy World Pack** (fake secret names, config snippets, error style). | `<=512` output tokens, `2s` timeout, `max 10 calls/hour per zone`, strict JSON Schema validation, **zero raw attacker headers/bodies** in the prompt (blocks prompt injection), scripted mock by default + optional Ollama URL. |
| **Tier 1 (Automatic Zero-Cost HMAC Fallback)** | Whenever the LLM is offline, times out, returns invalid JSON, or hits the per-zone budget cap, `decoy-vault` derives `decoy_seed = HMAC-SHA256(decoy_master_key, root_jti)` + Vela naming pools (`fulfillment-db-ro`, `carrier-webhook-key`). | `$0` cost, `<1ms`, distinct schemas across different `root_jti`s, **state-consistent within one session** via a bounded LRU (`max 256 lineages`, `<=4 MiB` RAM, `60s` TTL). |

**Enterprise Safety Invariants (never violate these):**
1. **Zero real data access:** `decoy-vault` has **no database credentials** and no network path to real `vault` or `svc-billing`.
2. **`critical_tier=true` exemption:** `svc-billing` is **hard-blocked** from decoy diversion (`blocked_by_critical`), even if someone replays a canary claiming to be `svc-billing`.
3. **Canary privilege isolation:** `vela_sk_live_<base64url>` is signed by an isolated `decoy_canary_key` that is **never** trusted for real authentication.
4. **Strictly defensive:** All deception stays inside `spiffe://vela.internal` — zero hack-back, zero outbound beacons.

---

## Step 2 · Start standalone `scripts/decoy_vault.py` and test polymorphism + state consistency

Launch the single-instance local `asyncio` decoy vault on `127.0.0.1:8089`:

**Run:**

```bash
python3 scripts/decoy_vault.py --host 127.0.0.1 --port 8089 &
DECOY_PID=$!
sleep 1
curl -fsS http://127.0.0.1:8089/healthz && echo
```

Now probe the decoy vault as **two different quarantined lineages** (`root-alpha` and `root-beta`), and probe `root-alpha` **twice** to confirm intra-session consistency:

**Predict:**
1. Will `root-alpha` and `root-beta` receive the same fake secret names and canary values? *(No — each `root_jti` gets a distinct polymorphic world and unique watermarked canary `vela_sk_live_<base64url>`.)*
2. If `root-alpha` requests the same secret path twice, will it get the same consistent fake secret name? *(Yes — served from the single-instance bounded LRU cache.)*

**Run:**

```bash
echo "=== Lineage A (call 1) ==="
curl -fsS -H "X-Vela-Root-JTI: root-alpha" http://127.0.0.1:8089/vault/secrets/customer-export | python3 -m json.tool

echo "=== Lineage A (call 2 — must stay consistent) ==="
curl -fsS -H "X-Vela-Root-JTI: root-alpha" http://127.0.0.1:8089/vault/secrets/customer-export | python3 -m json.tool

echo "=== Lineage B (must be polymorphic / distinct) ==="
curl -fsS -H "X-Vela-Root-JTI: root-beta" http://127.0.0.1:8089/vault/secrets/customer-export | python3 -m json.tool
```

**Check:**
- Both responses look identical in HTTP envelope and key format (`vela_sk_live_...`, with no `cnry` giveaway).
- Lineage A's two calls return consistent fake secret names/values, while Lineage B returns a distinct polymorphic schema and distinct canary.

---

## Step 3 · Verify the pre-JWT canary tripwire (`artex_decoy_engagement`)

In scenario 7 (`artex_decoy_engagement`), Worker A (`staging-worker`) is diverted into `decoy-vault`, grabs a watermarked `vela_sk_live_<base64url>` secret, and writes it into the attacker's shared knowledge graph. Ninety seconds later, **Worker B** (a completely different `root_jti`) replays that secret in `Authorization: Bearer vela_sk_live_...` or `X-Vela-Secret`.

Because `pep-gateway` checks `X-Vela-Secret` and **pre-JWT** `Authorization: Bearer vela_sk_live_*` against `decoy_canaries` *before* JWT signature validation rejects it:
- Worker B's request is immediately blocked (`canary_privilege_isolation_pass = true`).
- `control-plane` matches `HMAC-SHA256(decoy_canary_key, canary)` back to Worker A's `root_jti` and `incident_id`—catching cross-worker collusion (`canary_collusion_links_caught == 1`) with `0` false positives!

**Run (inspect `artex_decoy_engagement` in your generated dataset):**

```bash
python3 - <<'PY'
import json

rows = [
    json.loads(line)
    for line in open("generated/access_events.jsonl")
    if json.loads(line).get("scenario") == "artex_decoy_engagement"
]
print("Events in artex_decoy_engagement:", len(rows))
print("Distinct root_jtis involved:", sorted({r["root_jti"] for r in rows}))
PY
```

---

## Step 4 · Verify bounded async tarpit caps & offline-LLM fallback

A tarpit without resource limits becomes a self-DoS weapon. `scripts/decoy_vault.py` enforces:
- Jittered delay ramp: `min(base * 1.6^step + jitter, 2500ms)`
- `max_global_tarpit_slots = 64`
- `max_decoy_steps = 20`, `max_decoy_duration = 60s`
- `2s` read timeout, `16 KiB` body cap
- **Fast-`429` shed** immediately when all 64 slots are busy (protecting benign latency!)

Run the decoy test suite to prove all seven safety invariants—including a 200-connection saturation flood, offline/bad-schema/over-budget LLM fallback, prompt-injection isolation, and `critical_tier` exemption:

```bash
python3 -m pytest tests/test_decoy_vault.py -v
kill "$DECOY_PID" 2>/dev/null || true
```

**Check:** Every test in `tests/test_decoy_vault.py` passes cleanly!

---

## Step 5 · Mini-project: assemble your decoy engagement report

Save your verified results in `practice/lesson-12/decoy-engagement-report.json`:

```bash
mkdir -p practice/lesson-12
cat <<'JSON' > practice/lesson-12/decoy-engagement-report.json
{
  "lesson": "12",
  "distinct_schemas_across_root_jtis": true,
  "intra_session_state_consistent": true,
  "attacker_steps_wasted": 7,
  "canary_collusion_links_caught": 1,
  "critical_tier_divert_count": 0,
  "canary_privilege_isolation_pass": true,
  "llm_fallback_pass": true,
  "max_llm_calls_per_lineage": 1,
  "decoy_resource_cap_pass": true
}
JSON
```

**Pass criterion:**
- Distinct schemas across `root_jti`s with intra-session state consistency.
- `attacker_steps_wasted >= 5` and `canary_collusion_links_caught == 1` (`0` FPs).
- `critical_tier_divert_count == 0` (`svc-billing` never diverted) and `canary_privilege_isolation_pass == true`.
- `llm_fallback_pass == true` (`<=1` LLM call per lineage; prompt-injection probe never reaches LLM).
- `decoy_resource_cap_pass == true` (200-connection flood sheds cleanly with fast-`429` and `0%` benign latency impact).

---

<details>
<summary>Optional GCP Production Mapping: Isolated Decoy Project, Vertex AI &amp; Secret Manager Canaries</summary>

See [`deployment/gcp/decoy_project.tf`](../deployment/gcp/decoy_project.tf) for the full Terraform layout:

- **Isolated Decoy GCP Project (`vela-decoy-sandbox`):** Separate project with **zero** IAM bindings, VPC peering, or Shared VPC links back to production.
- **Single-Instance Capped Cloud Run:** Deploy `decoy-vault` with `--max-instances=1 --concurrency=64 --cpu=1 --memory=256Mi --timeout=15s` so an attacker flood can never trigger autoscaling wallet-drain.
- **Optional Vertex AI (Gemini Flash):** Structured JSON World-Pack generator (`max 1 call/root_jti`, `<=512` output tokens, per-zone quota cap, automatic Tier 1 HMAC fallback). **Never** pass raw attacker headers or bodies into the Vertex AI prompt.
- **Secret Manager Canary Secrets + `DATA_READ` Audit Logs:** `AccessSecretVersion` is a `DATA_READ` audit log and is **off by default**—you must explicitly enable `DATA_READ` audit logging on `secretmanager.googleapis.com` in the project IAM audit config, then route matching logs via **Audit Log Sink → Pub/Sub → Eventarc → `control-plane`** (and optionally **Security Command Center API v2**).
- **Solo-Sandbox Fallback (no GCP Org / unable to create a 2nd project):** Use a single-project zero-privilege service account `sa-decoy-vault`, label decoy secrets `env=decoy`, and replace SCC API v2 with a **Cloud Monitoring Log-Based Alert + Pub/Sub webhook**.

</details>

---

[← Lesson 11 · Defeating Decoy Saturation & Emergency-Lane Abuse](11-decoy-saturation-defense.md) | [Course Map](../README.md) | [Lesson 13 · 5-Config Adaptive Benchmark & Auditable Capstone →](13-adaptive-benchmark-capstone.md)
