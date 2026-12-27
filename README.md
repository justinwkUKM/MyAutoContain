# MyAutoContain · Machine-Speed Identity & Bounded Autonomous Containment

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB.svg)](https://www.python.org/)
[![PostgreSQL 17](https://img.shields.io/badge/PostgreSQL-17-4169E1.svg)](https://www.postgresql.org/)

*Sequel to MyAutoWAF*

Two internal services send traffic inside a 24/7 medical-supply hub during the same **45-second window**. One is loud and throwing errors; the other is quiet and sent only nine requests. Every decision in this course comes back to two questions:

1. **Did this identity cross a trust boundary it has never crossed before?**
2. **If we contain it automatically in seconds, what ordinary traffic breaks?**

In this hands-on learning project, you start with a five-minute paper puzzle and build up to a bounded autonomous containment system for workload identities. You will replace standing API keys with short-lived cryptographic **smart badges** (SPIFFE JWT-SVIDs), trace delegated **RFC 8693** token chains, revoke compromised lineages mid-flight with **CAEP** signals, protect critical services with blast budgets and circuit breakers, and verify every decision against a tamper-evident PostgreSQL audit chain—all on your own laptop with synthetic data and zero cloud billing required.

---

## Scope and verification

This repository is a defensive teaching lab for disposable environments and synthetic traffic. The local mesh uses SPIFFE-style names, a lab CA, JWTs and a simplified token exchange API. It demonstrates individual controls and does not claim protocol certification or production readiness. An operator submits actions to the mesh. Detection and target fan-in are offline exercises.

- [Shared policy code](deployment/services/policy.py) handles route permissions, scope changes, budget decisions and recovery in both the service stack and the replay.
- [Lesson 9A](lessons/09a-local-enterprise-mesh.md) exercises authenticated issuance, approval, overlapping rollback, restart expiry and decoy replay on two live gateways. Start with a fresh database or reapply [the schema](deployment/init.sql) to an existing lab before upgrading. Drain old actions first. Keep local keys and database credentials inside the sandbox.
- [Lesson 13](lessons/13-adaptive-benchmark-capstone.md) reports a deterministic offline replay. At seed 42, one authorized synthetic read succeeds before the fan-in alert. Both full profiles deny all further reads in that scenario. The strict zero-exposure check therefore fails. Use `--require-zero-exposure` to enforce that goal as the CLI exit status. Runtime is measured separately from the reproducible per-profile fingerprint.
- [The GCP track](deployment/gcp/README.md) requires a separate billable sandbox. Check the deployed services with the included verifier before drawing conclusions from Terraform validation.

---

## Start here · Your first decision in five minutes

No installation needed. Inside **Vela Fulfillment** (`spiffe://vela.internal`), a 24/7 automated medical-supply fulfillment hub, every service carries a short-lived smart badge. During a **45-second window**, two internal services fire requests:

| Service / Badge | Normal Targets | Reqs (45s) | 5xx Errors | Novel Target? | Token Hops (`depth`) |
| --- | --- | ---: | ---: | --- | ---: |
| `svc-billing` (`critical_tier=true`) | `svc-orders`, `vault/rotate` | 180 (4×) | 96 | No (`0`) | 1 |
| `staging-worker` (`critical_tier=false`) | `svc-orders` | 9 | 2 | Yes (`/vault/secrets/*`) | 3 (`root→child→leaf`) |

Pick your automated response before opening the reveal:

- **(A)** Auto-kill `svc-billing` immediately — it has 180 requests and 96 errors.
- **(B)** Ignore both — `staging-worker` only sent 9 requests.
- **(C)** Leave `svc-billing` running and cut off `staging-worker`'s entire badge chain.

<details>
<summary>Check your reasoning</summary>

**(C) is right.**

- Auto-killing loud `svc-billing` causes a **self-DoS** (denial of service against your own business). Notice that `svc-billing` touched `0` novel targets and stayed at `depth = 1`. A sudden 4× burst of 5xx errors on normal edges is the classic signature of a bad deployment retry storm—not a lateral pivot.
- Quiet `staging-worker` chained three delegated smart badges (`RFC 8693` token exchanges: `root → child → leaf`) to probe `/vault/secrets/*` for the very first time. Waiting for a human pager means the attacker exfiltrates secrets before anyone unlocks a laptop.
- The bounded response is to strip its risky scopes (**Rung 2: `shed_scope`**) and quarantine the **root badge** (**Rung 3: `quarantine_lineage`** on `root_jti`). Revoking only the leaf badge is not enough—an attacker holding the parent badge can mint a fresh sibling badge in two seconds.

</details>

**Change one thing.** What if **50 different workers** each send just **1 probe** to `/vault/secrets/customer-export` over 40 minutes, so no single badge looks noisy? Hold that question—you will defeat that exact multi-worker slow-drip attack in [Lesson 10](lessons/10-multi-worker-fan-in.md).

---

## The running analogy · Smart Badges & Automatic Airlock Rails

Throughout this course, imagine **Vela Fulfillment** as a physical 24/7 medical-supply facility:

- **Temporary Smart Badges** (Lessons 0–1): Instead of handing out permanent master brass keys, every worker receives a 15-minute cryptographic smart badge stamped with who minted it (`root_jti → parent_jti → jti`).
- **Corridor Maps & Shift Schedules** (Lessons 2–3): Door readers know which rooms each badge normally enters and when scheduled maintenance happens—so a noisy delivery jam never looks like a break-in.
- **Degrade-Before-Kill Airlocks** (Lesson 4): Before slamming a corridor shut, the building steps down privileges in order (`observe → shed_scope → quarantine_lineage → hard_kill`) and locks out automated kills on life-critical billing lanes.
- **Live Door-Reader Cancel Bulletins** (Lesson 5): When a badge chain is compromised, a signed bulletin triggers a policy refresh at each gateway. The issuer checks the same database inside its issuance transaction.
- **Per-Corridor Fuse Boxes** (Lesson 6): Each zone has its own blast budget and error-rate circuit breaker so a bad detector cannot trip the whole facility.
- **Tamper-Sealed Shift Logbook** (Lesson 7): Every security state change is hash-chained in PostgreSQL, and human approvals bind atomically to the exact badge state reviewed.
- **Outage Airlock Rules** (Lesson 8): If the central database goes dark for more than 30 seconds, each corridor follows an explicit 4-row fail-mode matrix without ever un-revoking a quarantined badge.
- **Advanced Operations** (Lessons 10–13): Catch 50 couriers peeking into the same vault room (L10), survive decoy floods (L11), divert attackers into a decoy staging room stocked with serialized fake med-crates (L12), and benchmark five containment strategies head-to-head (L13).

---

## Course map & independent tracks

```mermaid
flowchart LR
    L0["Lesson 0 (Optional Primer)"] --> Core["Core Track: Lessons 1–8 (Local + Collapsed GCP Callouts)"]
    Core --> Dep["Optional Enterprise Deployment: 9A → 9B (GCP) → 9C"]
    Core --> Adv["Optional Advanced Local: 10 → 11 → 12 (Polymorphic Decoys) → 13"]
```

### Runtime progression & `main`-runs-everything contract

- **`main` runs everything:** Every single lesson (`0`, `1–8`, `9A–9C`, and `10–13`) runs directly from `main` with zero mid-course branch switching or extra Git worktrees.
- **Runtime progression:** Core (`Lessons 1–8`) and Advanced Local (`Lessons 10–13`) run as **in-process Python modules** (plus a standalone local Python `asyncio` `decoy-vault` server in Lesson 12) against **1 local PostgreSQL 17 container**—zero cloud billing and zero LLM API keys required. Lesson `9A` runs the service implementations over HTTPS with mTLS between gateways and backends.
- **Independent post-core tracks:** After [Lesson 8](lessons/08-bounded-containment-simulation.md), choose either **Enterprise Deployment (`9A → 9B → 9C`)** or **Advanced Local (`10 → 11 → 12 → 13`)** in any order. They are 100% independent.
- **Consistent 4-part lesson cadence:** *What you need → Big Picture (analogy + Mermaid diagram) → Step-by-Step Tutorial (Predict → Run → Check) → Mini-Project (`practice/lesson-0N/`) & Self-Check* (plus collapsible Second-Pass Build Specs and collapsed `<details>` **Optional GCP Production Mapping** callouts in Lessons `1, 2, 4, 5, 7, 12`).

### Optional primer

| Lesson | Level | What you'll do |
| --- | --- | --- |
| [0. Standing keys vs. ephemeral smart badges](lessons/00-standing-keys-vs-smart-badges.md) | Easy · optional | Compare a leaked static API key against a 15-minute SPIFFE JWT-SVID and RFC 8693 delegation chain. |

### Core track (`Lessons 1–8` · 100% laptop-first, PostgreSQL 17 + Python 3.12+)

| Lesson | Level | What you'll do |
| --- | --- | --- |
| [1. Mint & trace a credential lineage](lessons/01-credential-lineage.md) | Easy | Issue ES256 JWT-SVIDs, run RFC 8693 exchanges, load `seed=42` into PostgreSQL, and trace `depth=3` chains with `WITH RECURSIVE`. |
| [2. Map normal trust edges & deployment context](lessons/02-trust-edges-and-deploy-context.md) | Easy | Build directed `identity → resource` trust graphs and join `deployments.jsonl` to filter noisy deploy retries. |
| [3. Detect lateral pivots & rogue agent loops](lessons/03-detect-lateral-pivots.md) | Moderate | Write a deterministic Python detector catching `ARTEX` burst pivots and authorized rogue agent loops with `0` false positives. |
| [4. Degrade-before-kill ladder & blast-radius replay](lessons/04-degrade-before-kill-ladder.md) | Moderate | Build the 4-rung ladder (`1_observe → 4_hard_kill`), protect `svc-billing` (`critical_tier=true`), and replay blast radius offline. |
| [5. Revoke mid-flight with CAEP, lineage eviction & issuer guard](lessons/05-mid-flight-caep-revocation.md) | Moderate | Sign RFC 8417 CAEP SETs, cascade `root_jti`, enforce the `token-issuer` exchange guard, and defeat PEP cache-lag races. |
| [6. Partition blast budgets & error-rate circuit breakers](lessons/06-blast-budgets-and-breakers.md) | Advanced | Configure per-zone `blast_budgets`, error-rate circuit breakers, and a baseline `emergency` lane. |
| [7. Tamper-evident audit chain & atomic stale-approval binding](lessons/07-audit-chain-and-approvals.md) | Advanced | Verify the `SECURITY DEFINER` SHA-256 `audit_log` chain and enforce atomic `state_hash`/`version` approval binding. |
| [8. Simulate bounded containment, 4-row fail-mode matrix & restart sweep](lessons/08-bounded-containment-simulation.md) | Advanced | Run the offline `PE → PA → PEP` loop, verify the 4-Row Fail-Mode Matrix under `>30s` DB outage, test `CONTAIN_KILL_SWITCH=1`, and rehearse restart expiry sweeps. |

### Optional enterprise deployment track (`9A → 9B → 9C`)

| Lesson | Level | What you'll do |
| --- | --- | --- |
| [9A. Local enterprise-pattern mesh](lessons/09a-local-enterprise-mesh.md) | Advanced · Local Compose | Run split `control-plane`, 2 `pep-gateway` replicas, `token-issuer`, and 3 backends on an `internal: true` mTLS network with `LISTEN/NOTIFY` CAEP push. |
| [9B. Independent cloud containment (GCP)](lessons/09b-gcp-independent-containment.md) | Advanced · GCP | Deploy private Cloud Run services, Secret Manager, Direct VPC Egress (`$0` idle), and Cloud SQL Postgres 17 with IAM DB Auth. |
| [9C. Enterprise hardening, chaos & break-glass drills](lessons/09c-enterprise-hardening-and-chaos.md) | Advanced · Local HA or GCP | Rehearse zero-downtime onboarding, live DB-partition chaos against the 4-Row Fail-Mode Matrix, KMS-signed break-glass, and revision rollback. |

### Optional advanced local track (`10 → 11 → 12 → 13` · no cloud required)

| Lesson | Level | What you'll do |
| --- | --- | --- |
| [10. Target-centric multi-worker fan-in detection](lessons/10-multi-worker-fan-in.md) | Advanced | Catch 50-worker slow-drip fan-in on `/vault/secrets/customer-export` (including allowed-scope probes) without flagging scheduled billing rotation. |
| [11. Defeating decoy saturation & emergency-lane abuse](lessons/11-decoy-saturation-defense.md) | Advanced | Attack Lesson 6's baseline budgets with a decoy flood, then harden with `(lane_id, root_jti)` dedup, locked updates, and rate-limited emergency containment. |
| [12. Polymorphic decoys, canary tripwires & agentic tarpits](lessons/12-polymorphic-decoys-and-tarpits.md) | Advanced | Divert quarantined lineages into a standalone local `asyncio` `decoy-vault`, serve watermarked `vela_sk_live_*` canaries, and link cross-worker collusion. |
| [13. 5-config adaptive benchmark & auditable capstone](lessons/13-adaptive-benchmark-capstone.md) | Advanced | Run `scripts/adaptive_harness.py --seed 42` (`<5s`), compare 5 defense configs across 5 adaptive tactics, and assemble an auditable capstone dossier. |

---

## Quick start (2 minutes)

You only need **Python 3.12+** to generate the full synthetic dataset and run the fast pure-Python test suite (no Docker required for Quick Start; Docker is used starting in Lesson 1 for PostgreSQL 17):

```bash
# From the root of your MyAutoContain checkout

# 1. Generate all 7 deterministic telemetry scenarios (stdlib-only, seed=42)
python3 scripts/generate_telemetry.py --seed 42 --out-dir generated

# 2. Run the 5-config adaptive benchmark (<5s, stdlib-only)
python3 scripts/adaptive_harness.py --seed 42 --out generated/benchmark/scorecard.json

# 3. Install optional lab dependencies (Postgres driver, ES256 crypto, pytest) and run tests
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
pytest
```

**Keep your work:** Save each lesson's mini-project inside `practice/lesson-0N/` (gitignored by default). Generated telemetry lives in `generated/` (also gitignored).

---

## Standards alignment & Google Cloud enterprise add-ons

The course uses these standards and frameworks as teaching references.

- **SPIFFE / SPIRE** (`spiffe.io`) — Cryptographic workload identities (`spiffe://vela.internal/...`) and short-lived X.509/JWT-SVIDs.
- **OAuth 2.0 Token Exchange (RFC 8693)** — Narrowly scoped downstream delegation creating an auditable `root_jti → parent_jti → jti` lineage.
- **OpenID SSF / CAEP over RFC 8417 Security Event Tokens (SETs)** — Real-time mid-flight revocation signals (`D3-CR`, `D3-ANCI`) so compromised tokens die in seconds rather than waiting for TTL expiry.
- **NIST SP 800-207** (Zero Trust `PE / PA / PEP`), **NISTIR 8596** (Cyber AI Profile), and **CISA ZTMM** (Zero Trust Maturity Model).
- **MITRE D3FEND** (`D3-CR`, `D3-ANCI`, `D3-DE` Decoy Environment, `D3-DO` Decoy Object, `D3-DUC` Decoy User Credential), **MITRE Engage** (Defensive Cyber Deception), and **MITRE ATLAS** (autonomous/agentic pivoting and Living-off-the-Land techniques).

### Google Cloud (GCP) enterprise add-ons

Core (`1–8`) and Advanced Local (`10–13`) are 100% free and laptop-first. When you want to see how each concept maps to production cloud infrastructure, open the collapsed **"Optional GCP Production Mapping"** callouts in Lessons `1, 2, 4, 5, 7, 12` or run the dedicated hands-on labs in [Lesson 9B](lessons/09b-gcp-independent-containment.md) and [Lesson 9C](lessons/09c-enterprise-hardening-and-chaos.md). The GCP labs use Cloud Run, Cloud SQL, Secret Manager and KMS. A billing alert is optional and does not limit spending. Follow the cleanup checklist in the deployment guide.

---

## Repository map

| Path | Purpose |
| --- | --- |
| [`lessons/`](lessons/00-standing-keys-vs-smart-badges.md) | All 16 step-by-step lessons (`0`, `1–8`, `9A–9C`, `10–13`). |
| [`scripts/generate_telemetry.py`](scripts/generate_telemetry.py) | Stdlib-only deterministic synthetic telemetry generator (`seed=42`, 7 scenarios). |
| [`scripts/adaptive_harness.py`](scripts/adaptive_harness.py) | Stdlib-only 5-config adaptive benchmark harness (`<5s` virtual tarpit time). |
| [`scripts/decoy_vault.py`](scripts/decoy_vault.py) | Standalone local `asyncio` polymorphic decoy server for Lesson 12. |
| [`deployment/init.sql`](deployment/init.sql) | PostgreSQL 17 schema (7 tables, 3 least-privilege roles, `append_audit_log(...)`). |
| [`deployment/docker-compose.yml`](deployment/docker-compose.yml) | Lesson 9A HA local mesh (2 PEP replicas, mTLS, `LISTEN/NOTIFY` CAEP). |
| [`deployment/gcp/README.md`](deployment/gcp/README.md) | Terraform and `gcloud` manifests for Lessons 9B, 9C, and 12 (GCP). |
| [`tests/test_generator.py`](tests/test_generator.py) | Fast pure-Python `pytest` verification suite (`<15s`, zero Docker). |
| [`Makefile`](Makefile) | Convenience targets (`generate`, `benchmark`, `test`, `check-links`, `up-9a`, `down-9a`, `gcp-destroy`). |

---

**First session** — New to workload identity and token exchange? Start with the 10-minute [Lesson 0 primer](lessons/00-standing-keys-vs-smart-badges.md). Ready to boot PostgreSQL and mint your first signed smart badge? Jump straight into [Lesson 1](lessons/01-credential-lineage.md).
