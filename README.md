# MyAutoContain

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB.svg)](https://www.python.org/)
[![PostgreSQL 17](https://img.shields.io/badge/PostgreSQL-17-4169E1.svg)](https://www.postgresql.org/)

**Learn how to contain fast-moving internal attacks across measured synthetic scenarios — without breaking your own systems.**  
*A hands-on sequel to [MyAutoWAF](https://github.com/justinwkUKM/MyAutoWAF), built to run on your laptop with deterministic synthetic data, simulated timing, and zero cloud billing. In the tested `seed=42` benchmark, both full configs allow 1 authorized synthetic read before fan-in detection and 0 subsequent reads, with zero false alarms on the synthetic baseline.*

---

## Why this course exists

When an attacker or rogue AI agent slips past your perimeter, they move between internal services in **seconds**, not hours. Waiting for a human to wake up is too slow — but blindly auto-killing noisy services causes an outage against your own business.

Every lesson in `MyAutoContain` comes back to two questions:

1. **Did this service cross a trust boundary it has never crossed before?**
2. **If we contain it automatically right now, what ordinary traffic breaks?**

You will build a working, auditable containment system step by step — replacing long-lived API keys with short-lived **smart badges**, tracing delegated token chains, revoking compromised badges mid-flight, protecting critical services with safety budgets, and trapping attackers in polymorphic decoys.

### Choose your starting point

| If you are... | Start here |
| --- | --- |
| **New to workload identity & Zero Trust** | Try the [5-minute puzzle](#try-it-in-5-minutes-no-setup-required) below, then start at [Lesson 0](lessons/00-standing-keys-vs-smart-badges.md). |
| **Ready to code locally right away** | Run the [2-minute Quick Start](#quick-start-2-minutes), then jump into [Lesson 1](lessons/01-credential-lineage.md). |
| **An experienced security or platform engineer** | Skim the [Scope & architecture notes](#for-experienced-engineers--scope--architecture), then explore [Lesson 9A (Local mTLS Mesh)](lessons/09a-local-enterprise-mesh.md), [Lesson 9B (GCP)](lessons/09b-gcp-independent-containment.md), or [Lesson 13 (Benchmark)](lessons/13-adaptive-benchmark-capstone.md). |

---

## Try it in 5 minutes (no setup required)

Imagine **Vela Fulfillment**, a 24/7 automated medical-supply hub where every internal service carries a short-lived smart badge. During a **45-second window**, two services send traffic:

| Service | Normal Targets | Requests (45s) | 5xx Errors | New Target? | Badge Hops |
| --- | --- | ---: | ---: | --- | ---: |
| `svc-billing` *(critical)* | `svc-orders`, `vault/rotate` | 180 (4× normal) | 96 | No (`0`) | 1 |
| `staging-worker` | `svc-orders` | 9 | 2 | Yes (`/vault/secrets/*`) | 3 (`root → child → leaf`) |

What should your automated defense do?

- **(A)** Kill `svc-billing` immediately — it has 180 requests and 96 errors.
- **(B)** Ignore both — `staging-worker` only sent 9 requests.
- **(C)** Leave `svc-billing` running and cut off `staging-worker`'s entire badge chain.

<details>
<summary>Check your answer</summary>

**(C) is right.**

- **Why not (A)?** `svc-billing` never touched a new target (`0` novel edges) and only used a single badge (`depth = 1`). A sudden burst of errors on normal paths is a bad deployment retry storm. Auto-killing it would take down billing (a **self-DoS**).
- **Why not (B)?** `staging-worker` chained three delegated badges (`RFC 8693` token exchanges) to probe `/vault/secrets/*` for the first time. Waiting for a human means secrets leak before anyone opens a laptop.
- **Why cut off the entire chain?** Revoking only the last ("leaf") badge is not enough — an attacker holding the parent badge can mint a fresh sibling badge in two seconds. You strip risky scopes first (**Rung 2: `shed_scope`**) and quarantine the **root badge** (`root_jti`, **Rung 3: `quarantine_lineage`**).

</details>

![Loud Retry Storm vs. Quiet Pivot: svc-billing sends 180 requests and 96 errors to normal rooms (do not auto-kill), while staging-worker chains root, child, and leaf badges to reach a new VAULT target (quarantine root badge).](assets/hero-retry-vs-pivot.jpg)

**Next challenge:** What if **50 different workers** each send just **1 probe** to `/vault/secrets/customer-export` over 40 minutes, so no single badge looks noisy? You will solve that exact attack in [Lesson 10](lessons/10-multi-worker-fan-in.md).

---

## How the course works

```mermaid
flowchart LR
    L0["Lesson 0 (Optional Primer)"] --> Core["Core Track: Lessons 1–8 (Laptop + Postgres)"]
    Core --> Dep["Optional Deployment Track: 9A → 9B (GCP) → 9C"]
    Core --> Adv["Optional Advanced Local: 10 → 11 → 12 (Decoys) → 13"]
```

- **Everything runs on `main`:** No branch switching or extra Git worktrees required.
- **Laptop-first:** Core (`1–8`) and Advanced Local (`10–13`) need only Python 3.12+ and 1 local PostgreSQL 17 container — zero cloud billing and zero LLM API keys.
- **Independent tracks after Lesson 8:** Take **Deployment (`9A–9C`)** or **Advanced Local (`10–13`)** in any order.
- **Consistent lesson flow:** Every lesson follows *What you need → Big Picture (analogy + diagram) → Predict / Run / Check → Mini-Project (`practice/lesson-0N/`) & Pass Check*. Optional Google Cloud production notes are tucked inside collapsed `<details>` boxes so beginners stay focused.

### The running analogy · Smart Badges & Airlocks

Think of Vela Fulfillment as a 24/7 physical medical warehouse:

- **Smart Badges** (L0–L1): 15-minute cryptographic badges stamped with who issued them, replacing permanent master keys.
- **Corridor Maps** (L2–L3): Door readers know each badge's normal rooms and scheduled maintenance windows.
- **Graduated Airlocks** (L4): Step down access (`observe → shed_scope → quarantine → hard_kill`) and never auto-kill critical billing lanes.
- **Cancel Bulletins** (L5): Revoke a compromised badge chain across every door reader and the badge-printing desk mid-flight.
- **Zone Fuse Boxes** (L6): Per-zone blast budgets and circuit breakers stop a buggy detector from shutting down the whole building.
- **Tamper-Sealed Logbook** (L7): Every security action is SHA-256 hash-chained in PostgreSQL, and human approvals lock to exact badge state.
- **Outage Rules** (L8): If the central database goes down, each corridor follows an explicit fail-mode rule without un-revoking quarantined badges.
- **Advanced Defense** (L10–L13): Catch 50 slow-drip couriers (L10), survive decoy floods (L11), trap attackers in a decoy staging room with fake med-crates (L12), and benchmark 5 defense strategies (L13).

![Bounded Containment and Polymorphic Decoy: normal svc-billing traffic flows safely while a compromised worker is diverted through a decoy airlock away from the real VAULT into a decoy room with a canary crate that wastes attacker time and leaks zero real data.](assets/hero-airlock-decoy.jpg)

---

## Quick start (2 minutes)

You only need **Python 3.12+** to generate the dataset and run the fast test suite (Docker is introduced in Lesson 1 for PostgreSQL 17):

```bash
# 1. Generate all 7 synthetic telemetry scenarios (stdlib-only, seed=42)
python3 scripts/generate_telemetry.py --seed 42 --out-dir generated

# 2. Run the 5-config adaptive benchmark (<5s, stdlib-only)
python3 scripts/adaptive_harness.py --seed 42 --out generated/benchmark/scorecard.json

# 3. Install lab dependencies and run the fast test suite
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
pytest
```

Save your mini-project outputs in `practice/lesson-0N/` (gitignored alongside `generated/`).

---

## Lesson index

### Optional primer

| Lesson | Level | What you'll learn |
| --- | --- | --- |
| [0. Standing keys vs. ephemeral smart badges](lessons/00-standing-keys-vs-smart-badges.md) | Easy | Why short-lived badges and delegation chains beat static API keys. |

### Core track (`Lessons 1–8` · Laptop-first, Python 3.12+ & PostgreSQL 17)

| Lesson | Level | What you'll build |
| --- | --- | --- |
| [1. Mint & trace a credential lineage](lessons/01-credential-lineage.md) | Easy | Issue ES256 badges, run token exchanges, and trace 3-hop chains in SQL. |
| [2. Map normal trust edges & deploy context](lessons/02-trust-edges-and-deploy-context.md) | Easy | Build normal service-to-service maps and filter noisy deploy retries. |
| [3. Detect lateral pivots & rogue agent loops](lessons/03-detect-lateral-pivots.md) | Moderate | Catch burst pivots and runaway authorized agents with zero false alarms on the synthetic baseline. |
| [4. Degrade-before-kill ladder & blast replay](lessons/04-degrade-before-kill-ladder.md) | Moderate | Step down privileges safely and protect `svc-billing` from automated kills. |
| [5. Revoke mid-flight with CAEP & issuer guard](lessons/05-mid-flight-caep-revocation.md) | Moderate | Push revocations to gateways and block sibling token minting mid-flight. |
| [6. Partition blast budgets & circuit breakers](lessons/06-blast-budgets-and-breakers.md) | Advanced | Cap automated containment per zone and halt runaway error spikes. |
| [7. Tamper-evident audit chain & approvals](lessons/07-audit-chain-and-approvals.md) | Advanced | Verify SHA-256 audit chains and bind human approvals atomically. |
| [8. Simulate containment, fail-modes & restarts](lessons/08-bounded-containment-simulation.md) | Advanced | Test a 4-row DB outage matrix, kill switches, and restart expiry sweeps. |

### Optional enterprise deployment track (`9A → 9B → 9C`)

| Lesson | Environment | What you'll deploy |
| --- | --- | --- |
| [9A. Local enterprise-pattern mesh](lessons/09a-local-enterprise-mesh.md) | Local Docker Compose | Two `pep-gateway` replicas, `control-plane`, `token-issuer`, and 3 backends over mTLS with PostgreSQL `LISTEN/NOTIFY`. |
| [9B. Independent cloud containment (GCP)](lessons/09b-gcp-independent-containment.md) | Google Cloud (billable) | Private Cloud Run services, Direct VPC Egress, Cloud SQL Postgres 17 with IAM DB Auth, and Secret Manager. |
| [9C. Hardening, chaos & break-glass drills](lessons/09c-enterprise-hardening-and-chaos.md) | Local HA or GCP | Zero-downtime onboarding, live DB outage chaos, offline ECDSA break-glass signing drill, and revision rollback. |

### Optional advanced local track (`10 → 11 → 12 → 13` · No cloud required)

| Lesson | Level | What you'll build |
| --- | --- | --- |
| [10. Multi-worker fan-in detection](lessons/10-multi-worker-fan-in.md) | Advanced | Catch 50 slow-drip workers targeting the same secret with zero false alarms on scheduled billing rotation. |
| [11. Decoy saturation & emergency-lane defense](lessons/11-decoy-saturation-defense.md) | Advanced | Survive budget-exhaustion decoy floods and protect the emergency lane. |
| [12. Polymorphic decoys & agentic tarpits](lessons/12-polymorphic-decoys-and-tarpits.md) | Advanced | Divert attackers into a local `decoy-vault`, serve canary secrets, and link colluding workers. |
| [13. 5-config adaptive benchmark & capstone](lessons/13-adaptive-benchmark-capstone.md) | Advanced | Benchmark 5 defense configs across 5 attacker tactics and build an auditable case dossier. |

---

## Capability matrix · Implemented live vs. Simulated / offline vs. Proposed extension

| Capability | Status | Where it lives |
| --- | --- | --- |
| ES256 smart badges, RFC 8693-style lineage exchange, mTLS mesh (`pep-1`, `pep-2`, `control-plane`, `token-issuer`) | **Implemented live** | [Lesson 9A](lessons/09a-local-enterprise-mesh.md), [`deployment/docker-compose.yml`](deployment/docker-compose.yml) |
| Lineage/identity containment (`1_observe`, `2_shed_scope`, `3_quarantine_lineage`, `4_hard_kill`), critical-tier kill exemption, atomic approvals, rollback, restart expiry | **Implemented live** | [`deployment/services/policy.py`](deployment/services/policy.py), [`tests/mesh_smoke.py`](tests/mesh_smoke.py) |
| PostgreSQL 17 `LISTEN/NOTIFY` CAEP-style revocation push, SHA-256 hash-chained audit log, live `>30s` DB-partition chaos drill | **Implemented live** | [`deployment/init.sql`](deployment/init.sql), [`tests/mesh_chaos.py`](tests/mesh_chaos.py) |
| Standalone local `decoy-vault` HTTP server with polymorphic canary tokens | **Implemented live** | [Lesson 12](lessons/12-polymorphic-decoys-and-tarpits.md), [`scripts/decoy_vault.py`](scripts/decoy_vault.py) |
| Optional GCP Cloud Run + Cloud SQL Postgres 17 + Terraform sandbox | **Implemented live (billable)** | [Lesson 9B](lessons/09b-gcp-independent-containment.md), [`deployment/gcp/README.md`](deployment/gcp/README.md) |
| 7-scenario synthetic telemetry (`seed=42`) and 5-config adaptive benchmark (simulated tarpit timing; 1 authorized synthetic read before fan-in detection, 0 subsequent reads) | **Simulated / offline** | [`scripts/generate_telemetry.py`](scripts/generate_telemetry.py), [`scripts/adaptive_harness.py`](scripts/adaptive_harness.py), [Lesson 13](lessons/13-adaptive-benchmark-capstone.md) |
| Target-centric 50-worker fan-in detector and decoy-saturation budget hardening scripts | **Simulated / offline** | [Lesson 10](lessons/10-multi-worker-fan-in.md), [Lesson 11](lessons/11-decoy-saturation-defense.md) |
| OpenSSL ECDSA P-256 break-glass ticket signing & verification drill | **Simulated / offline** | [Lesson 9C Step 3](lessons/09c-enterprise-hardening-and-chaos.md) |
| Live `pep-gateway` runtime enforcement of `target_type='target_resource'` containment actions | **Proposed extension** | [Lesson 10 Step 3](lessons/10-multi-worker-fan-in.md) |
| Live runtime break-glass ticket ingestion, automatic expiry enforcement, and OpenTelemetry (`trace_id`) trace export | **Proposed extension** | [Lesson 9C Step 3](lessons/09c-enterprise-hardening-and-chaos.md) |

---

## Project Lighthouse — Open Security Engineering Labs

`MyAutoContain` is part of **Project Lighthouse**, a pair of open, laptop-first defensive security engineering labs:

- **[MyAutoWAF](https://github.com/justinwkUKM/MyAutoWAF)** — External-perimeter entry point: build, test, and tune automated web application firewall rules and adaptive perimeter defenses.
- **MyAutoContain** *(this repository)* — Internal-containment companion: stop lateral movement after a perimeter bypass using short-lived workload identity, lineage revocation, blast budgets, and polymorphic decoys.

Community & governance: see [`CONTRIBUTING.md`](CONTRIBUTING.md) for contribution and testing guidelines, and [`SECURITY.md`](SECURITY.md) for defensive-only scope and private vulnerability reporting.

---

## For experienced engineers · Scope & architecture

<details>
<summary>Technical scope, verification details, and standards mapping</summary>

### Scope & honest boundaries
- **Teaching lab, not production software:** This repository is a defensive lab for disposable environments and synthetic traffic. The local mesh uses SPIFFE-style names, a lab CA, JWTs, and a simplified token-exchange API to teach individual controls without claiming protocol certification.
- **Shared policy engine:** [deployment/services/policy.py](deployment/services/policy.py) drives route permissions, scope shedding, budget checks, and recovery in both the live services and the offline replay.
- **Live mesh & chaos verification:** [Lesson 9A](lessons/09a-local-enterprise-mesh.md) tests authenticated issuance, atomic approvals, overlapping rollback, restart expiry, decoy replay, and a live database pause across two gateways (`tests/mesh_smoke.py` and `tests/mesh_chaos.py`). Start with a fresh database or reapply [deployment/init.sql](deployment/init.sql) when upgrading.
- **Offline benchmark calibration:** In [Lesson 13](lessons/13-adaptive-benchmark-capstone.md) at `seed=42`, one authorized synthetic read succeeds before the fan-in alert fires; both full profiles deny all further reads. Pass `--require-zero-exposure` to enforce strict zero-exposure as the CLI exit status.
- **Google Cloud sandbox:** [deployment/gcp/README.md](deployment/gcp/README.md) requires a separate billable GCP project. Billing alerts are optional and do not cap spending; always run the cleanup script after testing and verify live behavior with `deployment/gcp/verify.py`.

### Standards & frameworks referenced
- **SPIFFE / SPIRE** (`spiffe.io`) — Short-lived cryptographic workload identities (`spiffe://vela.internal/...`).
- **OAuth 2.0 Token Exchange (RFC 8693)** — Narrowly scoped downstream delegation (`root_jti → parent_jti → jti`).
- **OpenID SSF / CAEP (RFC 8417 SETs)** — Mid-flight revocation signals (`D3-CR`, `D3-ANCI`).
- **NIST SP 800-207** (Zero Trust `PE / PA / PEP`), **NISTIR 8596**, and **CISA ZTMM**.
- **MITRE D3FEND** (`D3-CR`, `D3-ANCI`, `D3-DE`, `D3-DO`, `D3-DUC`), **MITRE Engage**, and **MITRE ATLAS**.

</details>

### Repository map

| Path | Purpose |
| --- | --- |
| [`lessons/`](lessons/00-standing-keys-vs-smart-badges.md) | All 16 step-by-step lessons (`0`, `1–8`, `9A–9C`, `10–13`). |
| [`scripts/generate_telemetry.py`](scripts/generate_telemetry.py) | Stdlib-only synthetic telemetry generator (`seed=42`, 7 scenarios). |
| [`scripts/adaptive_harness.py`](scripts/adaptive_harness.py) | Stdlib-only 5-config adaptive benchmark (`<5s`, virtual tarpit time). |
| [`scripts/decoy_vault.py`](scripts/decoy_vault.py) | Standalone local `asyncio` polymorphic decoy server for Lesson 12. |
| [`deployment/init.sql`](deployment/init.sql) | PostgreSQL 17 schema (7 tables, 3 roles, `append_audit_log(...)`). |
| [`deployment/docker-compose.yml`](deployment/docker-compose.yml) | Lesson 9A local HA mesh (2 PEP replicas, mTLS, `LISTEN/NOTIFY`). |
| [`deployment/gcp/README.md`](deployment/gcp/README.md) | Google Cloud Terraform, bootstrap, verifier, and teardown guide. |
| [`tests/test_generator.py`](tests/test_generator.py) | Fast pure-Python `pytest` suite (`<15s`, zero Docker). |
| [`Makefile`](Makefile) | Shortcuts (`generate`, `benchmark`, `test`, `check-links`, `up-9a`, `down-9a`, `gcp-destroy`). |

---

**Ready to start?** Take the 10-minute [Lesson 0 primer](lessons/00-standing-keys-vs-smart-badges.md) if you are new to workload identity, or jump straight into [Lesson 1](lessons/01-credential-lineage.md) to mint your first signed smart badge.
