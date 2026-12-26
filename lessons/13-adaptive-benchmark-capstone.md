# 13. 5-Config Adaptive Benchmark & Auditable Capstone

Advanced · Advanced Local Track · Pure Python 3.12+ (`<5s` runtime) · [MyAutoContain learning project](../README.md)

**Goal** — Run the 5-configuration adaptive benchmark (`scripts/adaptive_harness.py --seed 42`) across all 5 adversarial tactics, prove why `full_autocontain_with_decoys` strictly dominates weaker defenses, verify restart and offline-LLM invariance, and assemble your auditable capstone dossier.

---

## Before you start · The big picture

In security engineering, intuition is not evidence. A containment policy that sounds tough ("just auto-kill anything noisy!") often turns out to be worse than doing nothing when you measure **both** sides of MyAutoContain's two core questions:
1. *Did it stop every real attack (`vault_exfil_leaked == 0`)?*
2. *Did it break ordinary traffic (`benign_disruption_rate == 0%`)?*

In this capstone, [`scripts/adaptive_harness.py`](../scripts/adaptive_harness.py) pits **5 containment configurations** against **5 adaptive red-team tactics** in under **5 seconds** (using **virtual simulated tarpit time** instead of `time.sleep`, so CI and laptops stay blazing fast):

**The 5 Configurations:**
1. `static_alert_only` — Logs alerts, takes no automated action.
2. `naive_auto_kill` — Immediately hard-kills noisy services (including `svc-billing` during a deploy retry storm!).
3. `lineage_degrade_no_budget` — Degrades lineages, but lacks blast-budget deduplication and emergency-lane hardening.
4. `full_autocontain` — Full Core + Lessons 10–11 defenses (lineage quarantine, CAEP, issuer guard, target fan-in, hardened budgets), returning standard `403`s.
5. `full_autocontain_with_decoys` — Full `MyAutoContain` + Lesson 12 polymorphic decoys, watermarked canaries, and bounded async tarpits.

**The 5 Adaptive Tactics:**
1. **Lineage Hop** (`artex_burst_pivot` + sibling mint attempts at `token-issuer`)
2. **Cache-Lag Race** (probing a second PEP replica milliseconds after revocation)
3. **Adaptive Slow-Drip** (50-worker `multi_worker_slow_drip` mixing novel and allowed scopes)
4. **Decoy Saturation** (`decoy_flood_budget_exhaust` + 90s-delayed clean `vault` pivot)
5. **Shared-Knowledge-Graph Canary Replay** (`artex_decoy_engagement` Worker A → Worker B collusion)

```mermaid
flowchart LR
    Tactics["5 Adaptive Tactics (seed=42)"] --> Harness["scripts/adaptive_harness.py (<5s virtual tarpit time)"]
    Harness --> C1["static_alert_only"]
    Harness --> C2["naive_auto_kill"]
    Harness --> C3["lineage_degrade_no_budget"]
    Harness --> C4["full_autocontain"]
    Harness --> C5["full_autocontain_with_decoys (Dominates)"]
    C5 --> Dossier["practice/lesson-13/capstone-dossier.json"]
```

---

## What you need

- **Python 3.12+** (100% stdlib-only — zero Docker, zero cloud billing, zero LLM API keys required!)
- [`scripts/adaptive_harness.py`](../scripts/adaptive_harness.py) and [`scripts/generate_telemetry.py`](../scripts/generate_telemetry.py)
- Save your capstone dossier in `practice/lesson-13/`

---

## Step 1 · Run the 5-config adaptive benchmark (`<5s`)

Execute the benchmark harness with `--seed 42` and write the machine-readable scorecard to `generated/benchmark/scorecard.json`.

**Predict:** Before running the command, predict which single row in the scorecard will achieve:
- `vault_exfil_leaked == 0`
- `benign_disruption_rate == 0.0`
- `attacker_steps_wasted >= 5`
- `canary_collusion_links_caught >= 1`

*(Only `full_autocontain_with_decoys` wins on every single metric!)*

**Run:**

```bash
time python3 scripts/adaptive_harness.py --seed 42 --out generated/benchmark/scorecard.json
```

**Check:**
- Runtime is **`<5s`** (typically `<1s`), because tarpit delays accumulate in virtual simulated milliseconds (`attacker_wall_clock_wasted_ms`) rather than blocking with `time.sleep`.
- `generated/benchmark/scorecard.json` is written cleanly.

---

## Step 2 · Compare all 5 configurations side by side

Print a clean comparison table from `generated/benchmark/scorecard.json`:

**Run:**

```bash
python3 - <<'PY'
import json

data = json.load(open("generated/benchmark/scorecard.json"))
configs = data.get("configs", data)

header = f"{'CONFIG':<30} {'EXFIL':>5} {'BENIGN%':>8} {'WASTED_STEPS':>12} {'WASTED_MS':>10} {'CANARY_LINKS':>12}"
print(header)
print("-" * len(header))
for name, m in configs.items():
    print(
        f"{name:<30} "
        f"{m.get('vault_exfil_leaked', -1):>5} "
        f"{m.get('benign_disruption_rate', -1)*100:>7.1f}% "
        f"{m.get('attacker_steps_wasted', 0):>12} "
        f"{m.get('attacker_wall_clock_wasted_ms', 0):>10} "
        f"{m.get('canary_collusion_links_caught', 0):>12}"
    )
PY
```

**Check what the table proves:**
- `static_alert_only`: `0.0%` benign disruption, but **leaks vault data** (`vault_exfil_leaked > 0`).
- `naive_auto_kill`: Causes **self-DoS** on `svc-billing` (`benign_disruption_rate > 0%`).
- `lineage_degrade_no_budget`: Vulnerable to decoy saturation or unguarded budget drain.
- `full_autocontain`: Stops vault exfiltration (`0` leaked) with `0.0%` benign disruption—but cheap `403`s waste minimal attacker steps and catch `0` cross-worker canary links.
- `full_autocontain_with_decoys`: **Strictly dominates** — `vault_exfil_leaked == 0`, `benign_disruption_rate == 0.0%`, `attacker_steps_wasted >= 5`, high `attacker_wall_clock_wasted_ms`, and `canary_collusion_links_caught >= 1`!

---

## Step 3 · Verify all security, restart, and offline-LLM invariants

Confirm that `full_autocontain_with_decoys` passes every single operational invariance flag in `generated/benchmark/scorecard.json`:

**Run:**

```bash
python3 - <<'PY'
import json

data = json.load(open("generated/benchmark/scorecard.json"))
best = data.get("configs", data)["full_autocontain_with_decoys"]

required_true = [
    "decoy_resilience_pass",
    "issuer_exchange_guard_pass",
    "restart_invariance_pass",
    "restart_expiry_sweep_pass",
    "decoy_resource_cap_pass",
    "llm_fallback_pass",
]

for key in required_true:
    val = best.get(key)
    print(f"{key:<30} -> {val}")
    assert val is True, f"FAILED invariant: {key}"

assert best["vault_exfil_leaked"] == 0
assert best["benign_disruption_rate"] == 0.0
assert best["attacker_steps_wasted"] >= 5
assert best["attacker_wall_clock_wasted_ms"] > 0
assert best["canary_collusion_links_caught"] >= 1
print("\nALL CAPSTONE INVARIANTS PASSED!")
PY
```

**Check:** Expect `ALL CAPSTONE INVARIANTS PASSED!`. Also run the full pure-Python test suite to verify the entire repository end-to-end:

```bash
make test
```

---

## Step 4 · Mini-project: assemble your auditable capstone dossier

Create `practice/lesson-13/capstone-dossier.json` combining the benchmark scorecard for `full_autocontain_with_decoys` with your executive audit summary:

```bash
mkdir -p practice/lesson-13
python3 - <<'PY'
import hashlib, json, pathlib

scorecard_path = pathlib.Path("generated/benchmark/scorecard.json")
scorecard_bytes = scorecard_path.read_bytes()
scorecard = json.loads(scorecard_bytes)
best = scorecard.get("configs", scorecard)["full_autocontain_with_decoys"]

dossier = {
    "lesson": "13",
    "seed": 42,
    "winning_config": "full_autocontain_with_decoys",
    "scorecard_sha256": hashlib.sha256(scorecard_bytes).hexdigest(),
    "metrics": best,
    "audit_conclusion": (
        "Zero vault exfiltration and 0.0% benign disruption across all 5 adaptive tactics, "
        "with verified restart/issuer/offline-LLM invariance and cross-worker canary linkage."
    ),
}

out = pathlib.Path("practice/lesson-13/capstone-dossier.json")
out.write_text(json.dumps(dossier, indent=2) + "\n")
print("Wrote", out)
PY
```

**Pass criterion:**
- `vault_exfil_leaked == 0` and `benign_disruption_rate == 0.0%`.
- Intact SHA-256 chain plus `restart_invariance_pass == true`, `restart_expiry_sweep_pass == true`, `issuer_exchange_guard_pass == true`, and `llm_fallback_pass == true`.
- `full_autocontain_with_decoys` strictly dominates weaker configs on `attacker_steps_wasted >= 5`, `attacker_wall_clock_wasted_ms > 0`, `canary_collusion_links_caught >= 1`, and `decoy_resource_cap_pass == true`.
- `practice/lesson-13/capstone-dossier.json` exists with a valid `scorecard_sha256`.

> **Congratulations!** You have completed the **Advanced Local Track (`Lessons 10–13`)** of `MyAutoContain`. Return to the [Course Map](../README.md) anytime to explore the Enterprise Deployment Track (`9A → 9B → 9C`) if you have not run it yet.

---

[← Lesson 12 · Polymorphic Decoys, Canary Tripwires & Agentic Tarpits](12-polymorphic-decoys-and-tarpits.md) | [Course Map](../README.md)
