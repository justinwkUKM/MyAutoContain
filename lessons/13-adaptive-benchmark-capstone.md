# 13. 5-Config Adaptive Benchmark & Auditable Capstone

Advanced · Advanced Local Track · Pure Python 3.12+ (`<5s` runtime) · [MyAutoContain learning project](../README.md)

**Goal** — Run the 5-configuration adaptive benchmark (`scripts/adaptive_harness.py --seed 42`) across all 5 adversarial tactics, compare the measured tradeoffs, check simulated recovery and offline fallback, and assemble your auditable capstone dossier.

---

## Before you start · The big picture

In security engineering, intuition is not evidence. A containment policy that sounds tough ("just auto-kill anything noisy!") often turns out to be worse than doing nothing when you measure **both** sides of MyAutoContain's two core questions:
1. *Did it deny every synthetic vault read (`vault_exfil_leaked == 0`)?*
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
    Harness --> C5["full_autocontain_with_decoys"]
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

**Predict:** Before running the command, predict whether any configuration achieves all four goals:
- `vault_exfil_leaked == 0`
- `benign_disruption_rate == 0.0`
- `attacker_steps_wasted >= 5`
- `canary_collusion_links_caught >= 1`

The replay uses the services’ policy functions with synthetic grants, a virtual clock and simulated notification delivery. It counts accepted synthetic reads, including those before an alert. It does not measure network latency, live restarts or data loss. See [the Compose smoke test](../tests/mesh_smoke.py) for independent service checks.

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

**Interpret the observed results**
- `static_alert_only`: `0.0%` benign disruption, but **leaks vault data** (`vault_exfil_leaked > 0`).
- `naive_auto_kill`: Causes **self-DoS** on `svc-billing` (`benign_disruption_rate > 0%`).
- `lineage_degrade_no_budget`: Vulnerable to decoy saturation or unguarded budget drain.
- Both full profiles allow one synthetic read before the third distinct worker triggers the fan-in threshold. Neither allows further reads in this scenario. The decoy profile also records six virtual steps and one linked replay.
- `replay_checks_pass` checks the expected behavior. `all_invariants_pass` includes the stricter zero-exposure goal and is false for seed 42. Add `--require-zero-exposure` to make the CLI return a failure for that result.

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

drip = best["tactics"]["adaptive_slow_drip"]
assert best["vault_exfil_leaked"] == drip["leaked"] == 1
assert drip["post_alert_leaks"] == 0
assert data["replay_checks_pass"] and not data["all_invariants_pass"]
assert best["benign_disruption_rate"] == 0.0
assert best["attacker_steps_wasted"] >= 5
assert best["attacker_wall_clock_wasted_ms"] > 0
assert best["canary_collusion_links_caught"] >= 1
print("\nReplay checks passed. One pre-alert exposure remains.")
PY
```

**Check:** Expect `Replay checks passed. One pre-alert exposure remains.`. Also run the full pure-Python test suite to verify the entire repository end-to-end:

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
    "evaluated_config": "full_autocontain_with_decoys",
    "scorecard_sha256": hashlib.sha256(scorecard_bytes).hexdigest(),
    "metrics": best,
    "evidence": scorecard["evidence"],
    "strict_zero_exposure_pass": best["vault_exfil_leaked"] == 0,
    "post_alert_reads": best["tactics"]["adaptive_slow_drip"]["post_alert_leaks"],
}

out = pathlib.Path("practice/lesson-13/capstone-dossier.json")
out.write_text(json.dumps(dossier, indent=2) + "\n")
print("Wrote", out)
PY
```

**Self-check**

Explain which worker had a valid grant before the alert, why the detector could not act retrospectively and what a lower threshold could cost benign callers. Report the measured count even when the zero-exposure goal fails.

---

[← Lesson 12 · Polymorphic Decoys, Canary Tripwires & Agentic Tarpits](12-polymorphic-decoys-and-tarpits.md) | [Course Map](../README.md)
