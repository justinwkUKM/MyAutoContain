# Google Cloud Sandbox (`Lessons 9B, 9C & 12`)

This folder deploys the **Vela Fulfillment** containment lab into a fresh, dedicated Google Cloud project. Follow [Lesson 9B](../../lessons/09b-gcp-independent-containment.md) for the step-by-step walkthrough.

> [!WARNING]
> **Billable teaching sandbox:** Use a disposable GCP project with billing enabled. Optional billing alerts do **not** cap spending, and this setup has no production SLA. Always run `./destroy.sh` and check billing when finished.

---

## Prerequisites

Install these tools locally before deploying:

- `gcloud` CLI (authenticated to your sandbox project)
- `terraform` **1.11+**
- `cloud-sql-proxy` **v2**
- Python **3.12+** with root `requirements.txt` (`psycopg`, `cryptography`)

### Environment variables

| Variable | Required? | Purpose |
| --- | --- | --- |
| `GCP_PROJECT_ID` | Yes | Dedicated disposable GCP project ID. |
| `GCP_REGION` | Yes | Deployment region (e.g. `us-central1`). |
| `GCP_ADMIN_PRINCIPAL` | Yes | Admin principal exempted from IAM Deny policies (`principal://goog/subject/...`). |
| `GCP_LAB_MEMBER` | Yes | Your sandbox operator IAM member (`user:you@example.com`). |
| `GCP_BILLING_ACCOUNT_ID` | Optional | Attaches a `$5` billing alert (does not stop spend). |

---

## What each script does

| Script | What it does |
| --- | --- |
| `deploy.sh` | Stages a minimal credential-free build context, builds the container via Cloud Build, and runs `terraform apply`. |
| `bootstrap.py` | Generates fresh signing and decoy keys as ephemeral write-only inputs, initializes the PostgreSQL schema over a local proxy, and clears the temporary bootstrap password. |
| `verify.py` | Exercises the deployed services from your workstation and records status codes and revision IDs without writing bearer tokens. |
| `destroy.sh` | Tears down Terraform-managed resources (pass `--pause-sql-only` to pause Cloud SQL between sessions). |

---

## Architecture & security notes (for experienced engineers)

- **Zero secrets in Terraform state or images:** `bootstrap.py` feeds signing and decoy material through Terraform `ephemeral` variables and write-only Secret Manager / SQL fields. If schema bootstrap fails, rerun `deploy.sh` to rotate the temporary password or destroy the sandbox.
- **IAM database auth & least privilege:** Runtime Cloud Run services connect to Cloud SQL using `CLOUD_IAM_SERVICE_ACCOUNT` users mapped to PostgreSQL roles (`pep_reader`, `engine_writer`).
- **Private networking:** `pep-gateway` reaches internal-only backends (`svc-orders`, `svc-billing`) over Direct VPC Egress + Private Google Access using verified Cloud Run service ID tokens and request-path policy refresh. No backend allows unauthenticated access, and no cloud endpoint exposes real vault secrets.
- **Single-account lab personas vs. production:** One operator can act as three lab personas (issuance, proposal, approval) to complete the exercise solo. Real production requires separate human identities and IAM grants.
- **Decoy sandbox:** Uses the same Python engine as the local mesh with mock generation and zero database permissions. Keep the default same-project configuration for the lab (a separate decoy project requires its own API enablement, networking, and image access).
- **Cleanup caveats:** Artifact Registry images, Cloud Build artifacts, and Cloud KMS keys have lifecycles outside Terraform destroy — verify cleanup in the GCP Console after running `destroy.sh`.

---

## Zero-cost local validation (no GCP account needed)

You can validate the Terraform configuration and run both mocked test plans offline with zero cloud credentials:

```bash
terraform -chdir=deployment/gcp init -backend=false
terraform -chdir=deployment/gcp validate
terraform -chdir=deployment/gcp test
```

## References

- [Google Cloud Run service-to-service authentication](https://cloud.google.com/run/docs/authenticating/service-to-service)
- [Google Cloud SQL IAM database authentication](https://cloud.google.com/sql/docs/postgres/iam-logins)
