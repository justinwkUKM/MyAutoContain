# MyAutoContain — Google Cloud (GCP) Enterprise Reference (`deployment/gcp/`)

This directory contains the Terraform and `gcloud` manifests for **Lesson 9B** (Independent Cloud Containment), **Lesson 9C** (Enterprise Hardening & Chaos), and the optional **Lesson 12** Isolated Decoy Sandbox.

## What Gets Deployed

| Component | GCP Primitive | Notes & Guardrails |
| --- | --- | --- |
| **Control Plane & PEP** | Cloud Run (`vela-control-plane`, `vela-pep-gateway`) | Uses **Direct VPC Egress** + **Private Google Access** (`$0` idle; avoids legacy ~$15/mo Serverless VPC Access connectors). `pep-gateway` runs `CAEP_MODE=poll` with `<=2s` TTL so Cloud Run CPU throttling never freezes revocations. |
| **Private Backends** | Cloud Run (`vela-svc-orders`, `vela-svc-billing`) | `INGRESS_TRAFFIC_INTERNAL_ONLY` + IAM invoker restricted strictly to `sa-vela-pep-gateway`. Direct external bypass returns `403`. |
| **State & Audit DB** | Cloud SQL PostgreSQL 17 (`db-f1-micro`) | **IAM DB Auth** via Cloud SQL Auth Proxy (zero static DB passwords). For production, disable Public IP (`ipv4_enabled = false`) in favor of Private IP (PSA/PSC). |
| **Secrets & Canaries** | Secret Manager + `DATA_READ` Audit Logs | `AccessSecretVersion` `DATA_READ` logs are explicitly enabled via `google_project_iam_audit_config` so canary replays trigger Pub/Sub alerts. |
| **Break-Glass Signing** | Cloud KMS (`EC_SIGN_P256_SHA256`) | Defaults to `SOFTWARE` (`$0.06/mo`). Toggle `kms_protection_level = "HSM"` (`$2.50/mo`, 24h destroy delay) for enterprise hardware backing. |
| **IAM Containment** | IAM v2 Deny Policy (`enable_iam_deny_policy`) | Uses FQDN whitelisted permissions and explicit `exceptionPrincipals` for `admin_principal` and `sa-vela-svc-billing` (`critical_tier=true`). |
| **Perimeter** | VPC-SC Dry-Run (`enable_vpc_sc`) | Requires a GCP Organization. **Solo-Account Fallback:** leave `enable_vpc_sc = false` and rely on Cloud Run internal ingress + IAM Invoker + IAM v2 Deny. |
| **Decoy Sandbox (L12)** | `decoy_project.tf` (`vela-decoy-vault`) | Hard-capped at `--max-instances=1`, `concurrency=64`, `cpu=1`, `memory=256Mi`, `timeout=15s`, zero prod IAM/VPC links. Optional Vertex AI Gemini Flash World-Pack toggle (`max 1 call/root_jti`, `<=512` tokens, per-zone quota cap, never raw attacker input). |
| **Cost Guardrail** | `$5` GCP Billing Budget Alert | Attached when `billing_account_id` is supplied. |

## Estimated Cost & Cleanup

- **4-hour ephemeral lab session:** **~$0.25–$0.50** (well under the `$5` budget alert).
- **Deploy:**
  ```bash
  GCP_PROJECT_ID="your-project-id" \
  GCP_ADMIN_PRINCIPAL="principal://goog/subject/you@example.com" \
  GCP_BILLING_ACCOUNT_ID="XXXXXX-XXXXXX-XXXXXX" \
  ./deployment/gcp/deploy.sh
  ```
- **Pause Cloud SQL overnight (`$0` compute):**
  ```bash
  GCP_PROJECT_ID="your-project-id" ./deployment/gcp/destroy.sh --pause-sql-only
  ```
- **Full teardown:**
  ```bash
  GCP_PROJECT_ID="your-project-id" \
  GCP_ADMIN_PRINCIPAL="principal://goog/subject/you@example.com" \
  ./deployment/gcp/destroy.sh
  ```
