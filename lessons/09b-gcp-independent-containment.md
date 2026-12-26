# 9B. Independent Cloud Containment on Google Cloud (GCP)

Advanced · Enterprise Deployment Track · Primary GCP Lab (`<$0.50` per 4h session) · [MyAutoContain learning project](../README.md)

**Goal** — Deploy Vela Fulfillment's containment architecture to real Google Cloud services—Cloud Run, Cloud SQL Postgres 17 with IAM DB Auth, Secret Manager, and Direct VPC Egress—while proving that containment runs **independently** of workload deploys and never breaks `svc-billing`.

---

## Before you start · The big picture

In Lesson 9A, you ran the mesh inside Docker Compose on your laptop. Moving to the cloud introduces a subtle architectural trap: teams often bundle security enforcement *inside* the business application container. If `svc-billing` needs an emergency containment rule, you should **never** have to rebuild or redeploy `svc-billing` to apply it.

Think of **independent containment** like a building's electronic access-control system: security officers can revoke a contractor's badge or lock the pharmacy wing from the security console without remodeling the pharmacy or shutting down its refrigerators.

In this lab, you deploy the exact same Vela Fulfillment architecture on **Google Cloud (GCP)** using free-tier-friendly, zero-static-key primitives:

- **Internal backends (`svc-orders`, `svc-billing`):** Cloud Run services locked down with `--ingress=internal --no-allow-unauthenticated` so the public internet cannot bypass the gateway.
- **Secret Manager:** Replaces the local `vault` container for real secret storage.
- **Independent `pep-gateway` & `control-plane`:** Cloud Run services using **Direct VPC Egress** (with **Private Google Access** enabled on the subnet—`$0` idle, avoiding legacy ~$15/mo Serverless VPC Access connectors).
- **Cloud SQL Postgres 17 (`db-f1-micro`):** Authenticated via **Cloud SQL IAM DB Auth** through the Cloud SQL Auth Proxy—zero static database passwords.
- **Workload Identity Federation (WIF):** Issues short-lived federated credentials instead of long-lived JSON service-account key files.

```mermaid
flowchart LR
    Caller["Authenticated Caller (WIF)"] -->|"JWT-SVID"| PEP["Cloud Run: pep-gateway (Direct VPC Egress)"]
    Caller -.->|"403 Forbidden (ingress=internal)"| Billing
    PEP -->|"Internal VPC"| Orders["Cloud Run: svc-orders"]
    PEP -->|"Internal VPC"| Billing["Cloud Run: svc-billing (critical_tier)"]
    PEP -->|"Private Google Access"| SM["Secret Manager (vault)"]
    PEP -->|"<=2s CAEP poll / IAM Auth"| SQL[("Cloud SQL Postgres 17 (db-f1-micro)")]
    CP["Cloud Run: control-plane"] -->|"IAM DB Auth"| SQL
```

---

## What you need

- A **Google Cloud project** with billing enabled (personal sandbox or test project—never run learning labs in production)
- **`gcloud` CLI** authenticated (`gcloud auth login` and `gcloud auth application-default login`)
- **Terraform >= 1.6** (or follow the `gcloud` commands in [`deployment/gcp/deploy.sh`](../deployment/gcp/deploy.sh))
- Review [`deployment/gcp/README.md`](../deployment/gcp/README.md) before applying

> **Cost & Safety Guardrail:** Before creating any cloud resource, set a **$5 Billing Budget Alert** in GCP Billing. An ephemeral 4-hour lab session costs **~$0.25–$0.50** total when you tear it down afterward with `make gcp-destroy`.

| Component | Configuration | Est. 4-Hour Cost |
| --- | --- | ---: |
| Cloud Run (`control-plane`, `pep-gateway`, `svc-orders`, `svc-billing`) | Free tier (2M requests/mo, scale-to-zero) | `$0.00` |
| Direct VPC Egress + Private Google Access | Built into VPC subnet (no legacy VPC connector) | `$0.00` |
| Cloud SQL Postgres 17 (`db-f1-micro`, zonal) | ~$0.015/hr + minimal storage | `~$0.06` |
| Secret Manager + Cloud Logging + Software KMS | Free tier / `$0.06/mo` Software KMS key | `~$0.06` |
| **Total 4-Hour Session** | **With `make gcp-destroy` after lab** | **`~$0.15–$0.50`** |

---

## Step 1 · Configure project variables and safety guardrails

Export your GCP project ID and preferred region (for example `us-central1`), and verify your active `gcloud` account.

**Run:**

```bash
export PROJECT_ID="your-vela-sandbox-project"
export REGION="us-central1"

gcloud config set project "$PROJECT_ID"
gcloud auth list
```

**Check:** Confirm the printed project ID is your sandbox project—not a shared or production project. Also verify you have a `$5` billing alert configured in the GCP Console under **Billing → Budgets & alerts**.

---

## Step 2 · Understand Cloud Run CAEP propagation (`<=2s` TTL polling vs. `LISTEN/NOTIFY`)

Before deploying, pause for one critical cloud engineering detail that trips up real teams:

- **GCP cannot individually revoke a Service Account OAuth2 access token mid-flight** (disabling a SA takes ~1–5 minutes; IAM revocation takes ~1–7 minutes). That is why `pep-gateway` enforces **data-plane CAEP revocation** on Vela's app-level `root_jti`.
- On **Cloud Run with default CPU throttling** (scale-to-zero, `$0` idle), background `LISTEN/NOTIFY` loops freeze between requests!
- Furthermore, **Pub/Sub Push** delivers to only **one** Cloud Run replica (not broadcast to all replicas), and `db-f1-micro` caps `max_connections=25`.

**Therefore, on Cloud Run you have two clean options:**
1. **Default for this lab (`CAEP_MODE=poll`):** Request-path TTL polling (`<=2s` cache TTL) from `pep-gateway` to Cloud SQL—works cleanly with default Cloud Run scale-to-zero (`$0` idle) and never exhausts `db-f1-micro`'s 25-connection limit.
2. **Always-on production alternative (`CAEP_MODE=listen`):** Enable `--no-cpu-throttling --min-instances=1 --max-instances=2` and cap each replica's connection pool to `max_size=3` (keeping total connections `<=12`, well under `db-f1-micro`'s 25-connection cap).

---

## Step 3 · Provision the GCP lab stack

Inspect [`deployment/gcp/main.tf`](../deployment/gcp/main.tf) and [`deployment/gcp/deploy.sh`](../deployment/gcp/deploy.sh), then deploy the stack:

**Predict:** Which Cloud Run services will accept direct external HTTPS requests, and which ones will reject direct external requests with `403`? *(Only `pep-gateway` and `control-plane` are reachable from your authenticated client; `svc-orders` and `svc-billing` use `--ingress=internal --no-allow-unauthenticated`.)*

**Run:**

```bash
bash deployment/gcp/deploy.sh "$PROJECT_ID" "$REGION"
```

*(Alternatively, run `terraform -chdir=deployment/gcp init && terraform -chdir=deployment/gcp apply -var="project_id=$PROJECT_ID" -var="region=$REGION"`.)*

**Check:** Record the Cloud Run URLs and `svc-billing`'s **current revision ID** before running any containment actions:

```bash
gcloud run services list --region="$REGION" \
  --format="table(metadata.name, status.url, status.latestReadyRevisionName)"
```

Save `svc-billing`'s revision name (for example `svc-billing-00001-abc`)—you will verify at the end of Step 5 that it **never changed**.

---

## Step 4 · Prove direct backend bypass returns `403`

Attempt to call the internal `svc-billing` Cloud Run URL directly from your laptop without going through `pep-gateway`.

**Predict:** Even if you know the exact `svc-billing` URL, what HTTP status code will Google Cloud return? *(`403 Forbidden`, enforced by `--ingress=internal` and `--no-allow-unauthenticated`.)*

**Run:**

```bash
BILLING_URL=$(gcloud run services describe svc-billing --region="$REGION" --format='value(status.url)')
curl -s -o /dev/null -w "Direct svc-billing bypass: %{http_code}\n" "$BILLING_URL/healthz"
```

**Check:** Expect `Direct svc-billing bypass: 403`.

---

## Step 5 · Execute independent scope-shedding & rollback without touching `svc-billing`

Now exercise live containment through `control-plane` and `pep-gateway` while `svc-billing` stays completely untouched:

1. Call `control-plane` to apply Rung 2 (`2_shed_scope`) on a test `staging-worker` lineage (`ttl_seconds=60`).
2. Within 2 seconds (`<=2s` CAEP poll window), verify `pep-gateway` blocks the shed scope (`vault:read`) while continuing to allow `orders:read`.
3. Roll back the action (or wait for TTL expiry) and verify access restores cleanly.
4. Re-check `svc-billing`'s Cloud Run revision ID.

**Run:**

```bash
CP_URL=$(gcloud run services describe control-plane --region="$REGION" --format='value(status.url)')
ID_TOKEN=$(gcloud auth print-identity-token)

# Trigger Rung 2 scope-shedding on staging-worker test lineage
curl -fsS -X POST "$CP_URL/contain" \
  -H "Authorization: Bearer $ID_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"incident_id":"inc-9b-cloud","target_type":"lineage","target_id":"jti-cloud-test-root","rung":"2_shed_scope","shed_scopes":["vault:read"],"budget_lane":"zone:staging","ttl_seconds":60}' \
  | python3 -m json.tool

# Confirm svc-billing revision ID did NOT change
gcloud run services describe svc-billing --region="$REGION" \
  --format='value(status.latestReadyRevisionName)'
```

**Check:**
- `control-plane` accepts the containment action and logs it to Cloud SQL via IAM DB Auth (zero static DB passwords).
- `svc-billing`'s `latestReadyRevisionName` is **identical** to Step 3—proving containment is 100% independent of application deployments.

> **Production hardening note:** For simplicity in a `$0.50` sandbox, Cloud SQL may allow authorized proxy connections; in production, disable Cloud SQL Public IP entirely in favor of Private IP (Private Services Access / Private Service Connect).

---

## Step 6 · Mini-project: write your cloud containment proof & tear down safely

Create `practice/lesson-09b/cloud-containment-proof.md` recording:
1. Your `Direct svc-billing bypass` HTTP status (`403`).
2. `svc-billing`'s Cloud Run revision ID **before** and **after** live scope-shedding and rollback (must match).
3. Why `CAEP_MODE=poll` (`<=2s` TTL) is the default on scale-to-zero Cloud Run instead of background `LISTEN/NOTIFY` or Pub/Sub Push.
4. Confirmation that you ran `make gcp-destroy` (or paused Cloud SQL) after finishing.

```bash
mkdir -p practice/lesson-09b
cat <<'MD' > practice/lesson-09b/cloud-containment-proof.md
# Lesson 9B · Cloud Containment Proof

- **Direct `svc-billing` bypass status:** `403`
- **`svc-billing` revision before containment:** `svc-billing-00001-...`
- **`svc-billing` revision after scope-shed & rollback:** `svc-billing-00001-...` (unchanged)
- **CAEP mode used:** `poll` (`<=2s` TTL on scale-to-zero Cloud Run; avoids frozen `LISTEN/NOTIFY` loops and respects `db-f1-micro` `max_connections=25`)
- **Teardown status:** Verified via `make gcp-destroy`
MD
```

**Mandatory cleanup (stop billing right now!):**

If you are moving straight to Lesson 9C on GCP, you can pause Cloud SQL between sessions; otherwise destroy everything immediately:

```bash
# Option A: Full teardown (recommended — $0 ongoing cost)
make gcp-destroy

# Option B: Pause Cloud SQL only (if continuing to 9C shortly)
gcloud sql instances patch vela-postgres --activation-policy=NEVER
```

**Pass criterion:**
- Direct bypass to `svc-billing` returns `403`.
- Live scope-shedding and rollback execute through `control-plane`/`pep-gateway` while `svc-billing`'s Cloud Run revision ID remains unchanged.
- Sandbox resources are cleanly destroyed (`make gcp-destroy`) or paused.

---

[← Lesson 9A · Local Enterprise-Pattern Mesh](09a-local-enterprise-mesh.md) | [Course Map](../README.md) | [Lesson 9C · Enterprise Hardening, Chaos & Break-Glass Drills →](09c-enterprise-hardening-and-chaos.md)
