# 0. Standing Keys vs. Ephemeral Smart Badges

Easy · Optional Primer · [MyAutoContain learning project](../README.md)

**Goal** — Compare a leaked static API key against a 15-minute cryptographic smart badge (**SPIFFE JWT-SVID**) with **RFC 8693** delegation lineage, and identify the two security gaps that short lifetimes alone still cannot close.

---

## What you need

- **Python 3.12+** (standard library only—no Docker, no PostgreSQL, and no cloud account needed for Lesson 0)
- A terminal open in the `MyAutoContain` repository root (the folder containing `README.md` and `lessons/`)
- 10 minutes

> **Tip:** Save your mini-project notes inside `practice/lesson-00/`. The `practice/` folder is gitignored by default so your notes stay local.

---

## Before you start · The big picture

Imagine **Vela Fulfillment**, our 24/7 automated medical-supply warehouse, runs on two very different door-access philosophies:

1. **Master Brass Keys (Standing API Keys):** Every service gets a permanent secret string like `vela_prod_key_9f8a7c...` stored in an environment variable. If a thief photographs that key from a staging log, the key opens every door it was ever granted—at 3:00 AM, from any room, for months—until an engineer notices and rotates it everywhere.
2. **Temporary Smart Badges (SPIFFE JWT-SVIDs + RFC 8693 Delegation):** Every workload receives a cryptographic identity (`spiffe://vela.internal/ns/prod/sa/svc-orders`) backed by a 15-minute signed badge (**SVID** = SPIFFE Verifiable Identity Document). When `svc-orders` asks `svc-billing` to act on its behalf, it exchanges its badge for a **narrower child badge** stamped with its family tree: `root_jti → parent_jti → jti`.

```mermaid
flowchart LR
    subgraph Old["Standing Key (Master Brass Key)"]
        K["Static API Key (no expiry, no hops)"] --> D1["Works anywhere until manual rotation"]
    end
    subgraph New["Smart Badge (SPIFFE + RFC 8693)"]
        R["Root Badge (root_jti, 15m TTL)"] --> C["Child Badge (parent_jti, narrower scope)"]
        C --> L["Leaf Badge (jti, depth=3)"]
    end
```

Short-lived badges dramatically shrink the blast window—from months down to 15 minutes. **But 15 minutes is an eternity for an automated attacker.** An **AOF** (*Autonomous Offensive Framework*) or **ARTEX** (*Autonomous Red-Team Exploration*, a multi-agent pivot framework) can probe dozens of internal endpoints, chain three token exchanges, and exfiltrate secrets in **45 seconds**.

That is why `MyAutoContain` exists: short lifetimes are the floor, not the finish line.

---

## Step 1 · Inspect a standing key vs. a smart badge side by side

Look at the difference between what a door reader sees when a service presents a static API key versus a delegated SPIFFE JWT-SVID:

| Property | Standing API Key | Ephemeral Smart Badge (SPIFFE JWT-SVID + RFC 8693) |
| --- | --- | --- |
| **Lifetime (`exp`)** | Months or unlimited | Short (`15 minutes` / `900s`) |
| **Workload identity** | Shared secret string | Cryptographic URI (`spiffe://vela.internal/ns/staging/sa/staging-worker`) |
| **Delegation chain** | Invisible | Explicit (`root_jti → parent_jti → jti`, `depth`) |
| **Scope narrowing** | Often broad (`*` or `admin`) | Narrowed on each hop (`orders:read` → `billing:read`) |
| **Mid-flight kill** | Rotate secret & restart services | Signed **CAEP** revocation signal on `root_jti` (Lesson 5) |

Notice what happens when a static key leaks: the defender has no way to tell *which* service delegated it or *how many hops* it traveled. With a smart badge, every request carries a signed family tree.

---

## Step 2 · Predict what a 15-minute TTL stops—and what it misses

Suppose an attacker compromises `staging-worker` at `10:00:00` and steals a valid 15-minute smart badge (`exp = 10:15:00`, `root_jti = jti-root-01`).

**Predict before running the script:**
1. If you rely **only** on the 15-minute `exp` timestamp (no active revocation), can the attacker reuse that stolen badge at `10:00:30`?
2. Suppose you detect the intrusion at `10:00:45` and revoke **only** the leaf badge (`jti-leaf-03`), leaving `jti-root-01` active at the token issuer. What can the attacker do at `10:00:47`?

Now run a short Python simulation to verify your prediction:

```bash
python3 - <<'PY'
from datetime import datetime, timedelta, timezone

issued_at = datetime(2026, 1, 15, 10, 0, 0, tzinfo=timezone.utc)
expires_at = issued_at + timedelta(minutes=15)

# Simulated attacker timeline after stealing root_jti at 10:00:00
events = [
    ("10:00:05", "exchange", "jti-root-01 -> jti-child-02 (depth=2)"),
    ("10:00:12", "exchange", "jti-child-02 -> jti-leaf-03 (depth=3)"),
    ("10:00:25", "probe",    "jti-leaf-03 hits /vault/secrets/customer-export"),
    ("10:00:45", "defense",  "Defender revokes ONLY jti-leaf-03"),
    ("10:00:47", "exchange", "Attacker uses jti-root-01 to mint sibling jti-leaf-04!"),
]

print(f"Badge issued: {issued_at.isoformat()} | Static TTL expires: {expires_at.isoformat()}\n")
for ts, kind, detail in events:
    print(f"  [{ts}] {kind:8s} | {detail}")

print("\nRemaining TTL at 10:00:47:", int((expires_at - datetime(2026, 1, 15, 10, 0, 47, tzinfo=timezone.utc)).total_seconds()), "seconds")
PY
```

**Expected output:**

```text
Badge issued: 2026-01-15T10:00:00+00:00 | Static TTL expires: 2026-01-15T10:15:00+00:00

  [10:00:05] exchange | jti-root-01 -> jti-child-02 (depth=2)
  [10:00:12] exchange | jti-child-02 -> jti-leaf-03 (depth=3)
  [10:00:25] probe    | jti-leaf-03 hits /vault/secrets/customer-export
  [10:00:45] defense  | Defender revokes ONLY jti-leaf-03
  [10:00:47] exchange | Attacker uses jti-root-01 to mint sibling jti-leaf-04!

Remaining TTL at 10:00:47: 853 seconds
```

**Check:** Even with a short 15-minute badge, **853 seconds** remain after detection! Two critical gaps remain wide open:
1. **Mid-flight reuse before expiry:** A stolen badge remains valid until `exp` unless door readers receive a real-time revocation signal (which you will build with **CAEP** in [Lesson 5](05-mid-flight-caep-revocation.md)).
2. **Child-token (sibling) minting:** Revoking only the leaf badge (`jti-leaf-03`) leaves `jti-root-01` alive, so the attacker immediately calls `/token/exchange` to mint a brand-new sibling badge (`jti-leaf-04`). Containment must cascade to the **`root_jti`** *and* block new exchanges at the token issuer.

---

## Step 3 · Preview the synthetic telemetry you will use in Lessons 1–8

Run the deterministic telemetry generator (`seed=42`, 100% Python standard library) and inspect its manifest:

```bash
python3 scripts/generate_telemetry.py --seed 42 --out-dir generated
cat generated/manifest.json
```

**Check:** Confirm `generated/manifest.json` lists all 7 Vela Fulfillment scenarios (`normal_ops`, `noisy_deploy_retry_storm`, `artex_burst_pivot`, `multi_worker_slow_drip`, `decoy_flood_budget_exhaust`, `rogue_internal_agent_loop`, and `artex_decoy_engagement`) along with row counts and SHA-256 hashes. Every lesson in this course builds on this exact deterministic dataset.

---

## Step 4 · Mini-project & self-check

Create your first lab note at `practice/lesson-00/credential-comparison.md`:

```bash
mkdir -p practice/lesson-00
```

In `practice/lesson-00/credential-comparison.md`, write a concise comparison covering:
1. Two advantages of a 15-minute SPIFFE JWT-SVID + RFC 8693 lineage over a static API key.
2. **The two gaps that static TTLs alone cannot close** (explain each in 1–2 sentences using the Vela Fulfillment smart-badge analogy).
3. Why revoking `jti-leaf-03` without quarantining `root_jti` fails against an automated pivot framework (`ARTEX`).

> **Pass:** Correctly names 2 gaps static TTLs cannot close (mid-flight reuse before expiry, child-token minting).

### Quick self-check

1. Why does a static 15-minute TTL fail to stop an automated pivot that runs in 45 seconds?
2. If you revoke `jti-leaf-03` at a Policy Enforcement Point (`PEP`), why can the attacker still reach `/vault/secrets/*` two seconds later?
3. What does `root_jti` represent in an RFC 8693 delegation chain?

<details>
<summary>Check your answers</summary>

1. Because the token stays cryptographically valid for the remaining ~14 minutes; without active mid-flight revocation, door readers keep accepting it until `exp`.
2. If the attacker still holds `jti-root-01` or `jti-child-02` and the token issuer does not block exchanges for quarantined lineages, the attacker can mint a fresh sibling badge (`jti-leaf-04`).
3. `root_jti` is the unique token ID (`jti`) of the original ancestor badge at the head of the delegation chain, allowing containment to quarantine the entire family tree at once.

</details>

<details>
<summary>Second-pass build spec (architecture note)</summary>

When you move from tutorials to full-system architecture in Lessons 1–8 and 9A:
- Every workload identity uses the SPIFFE trust domain `spiffe://vela.internal/ns/<namespace>/sa/<service>`.
- Every delegated JWT-SVID carries `jti`, `parent_jti`, `root_jti`, `depth`, `iat`, `exp`, and `scope`, signed with **ES256** (ECDSA P-256 + SHA-256).
- All containment decisions target `root_jti` (for lineage quarantine) or `target_resource` (for multi-worker fan-in), never just a single ephemeral leaf `jti`.

</details>

---

[Course Map](../README.md) · [Next: Lesson 1 — Mint & Trace a Credential Lineage →](01-credential-lineage.md)
