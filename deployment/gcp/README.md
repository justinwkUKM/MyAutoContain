# Google Cloud sandbox

Follow [Lesson 9B](../../lessons/09b-gcp-independent-containment.md) for the exact setup, verification and teardown commands. Use a fresh dedicated project with billing enabled. This is a teaching deployment and has no production service-level guarantees.

## What the scripts do

- `deploy.sh` stages a small build context, submits Cloud Build and applies Terraform. It needs Terraform 1.11+, gcloud, the Cloud SQL Auth Proxy v2 executable and the root Python requirements. Set `GCP_PROJECT_ID`, `GCP_REGION`, `GCP_ADMIN_PRINCIPAL` and `GCP_LAB_MEMBER`. The optional `GCP_BILLING_ACCOUNT_ID` enables a $5 alert.
- `bootstrap.py` supplies fresh signing and decoy material via ephemeral Terraform inputs and write-only Secret Manager fields. A temporary database password initializes the schema through a local proxy. The bootstrap transaction clears that password. If initialization fails, rerun the deployment to rotate it or destroy the sandbox. Runtime services use Cloud SQL IAM users mapped to PostgreSQL permission groups.
- The operator can act as three dedicated lab personas to demonstrate issuance, proposal and approval. This teaches the roles on a single account. Production separation of duties requires separate people and IAM grants. No backend grants unauthenticated access.
- The gateway uses Direct VPC Egress, Private Google Access, Cloud Run service ID tokens and request-path policy refresh. Orders and billing are private. There is no cloud endpoint for real vault secrets. The optional decoy uses the same Python engine as the local mesh with mock generation and no database permissions. Use the default same-project configuration for this exercise. A separate decoy project needs its own API enablement, network design and image access.
- `verify.py` records actual status codes and revision IDs without writing bearer tokens. Run the verifier from the same workstation and Terraform state directory used for deployment.
- `destroy.sh` removes Terraform-managed resources. Artifact Registry and Cloud Build artifacts created outside Terraform can remain. KMS resources have separate lifecycles. Use a disposable project and check billing after cleanup.

## Local checks

Run `terraform -chdir=deployment/gcp init -backend=false`, then `terraform -chdir=deployment/gcp validate` and `terraform -chdir=deployment/gcp test`. Both test plans mock Google providers, so no cloud credentials or resources are needed.

See Google’s [Cloud Run service authentication guide](https://cloud.google.com/run/docs/authenticating/service-to-service) and [Cloud SQL IAM login guide](https://cloud.google.com/sql/docs/postgres/iam-logins).
