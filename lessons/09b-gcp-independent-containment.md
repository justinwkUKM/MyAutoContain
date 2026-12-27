# 9B. Independent Cloud Containment on Google Cloud (GCP)

Advanced · Optional, billable sandbox · [Course map](../README.md)

**Goal** — Measure whether a workload can lose and regain its orders permission while the billing deployment stays unchanged.

Use a dedicated, disposable project. Review [the deployment guide](../deployment/gcp/README.md) first. This lab is a cloud reference implementation. Terraform validation only checks configuration. Treat a live run as unverified until the script records the expected response codes.

## 1 · Prepare the project

Install Terraform 1.11 or newer, gcloud, Cloud SQL Auth Proxy v2 (`cloud-sql-proxy`) and the Python dependencies from Lesson 1. Use an account authorized to create the lab infrastructure and configure a billing alert. Alerts do not cap spending.

```bash
export GCP_PROJECT_ID="your-disposable-project"
export GCP_REGION="us-central1"
gcloud auth login
gcloud auth application-default login
export GCP_LAB_MEMBER="user:$(gcloud config get-value account)"
export GCP_ADMIN_PRINCIPAL="principal://goog/subject/$(gcloud config get-value account)"
# Optional if you already have a project budget alert
# export GCP_BILLING_ACCOUNT_ID="XXXXXX-XXXXXX-XXXXXX"
gcloud projects describe "$GCP_PROJECT_ID" --format='value(projectId)'
```

## 2 · Predict the outcomes

Cloud Run checks the invoking principal. The issuer and control plane also verify audience-bound Google ID tokens for the lab personas. The gateway validates the separate workload token and calls private backends with a service identity. It refreshes its policy on requests after a two-second cache interval. Consider the time between committing a change and the next refresh.

## 3 · Deploy

The deployment script enables APIs, builds an image, applies Terraform without an interactive confirmation and initializes the database. Only run it in the designated sandbox.

```bash
bash deployment/gcp/deploy.sh
```

## 4 · Verify independent containment

```bash
python3 deployment/gcp/verify.py
cat practice/lesson-09b/cloud-containment-proof.json
```

The verifier checks that direct external access to billing is denied (403 or 404). It mints a real staging-worker token, checks a baseline read, sheds `orders:read`, waits for the cache interval and checks for 403. It rolls back the action and expects 200 again. Compare both billing revision IDs. A failed check stops the verifier without producing a new success receipt.

## 5 · Mini-project and teardown

Record the observed status sequence, the billing revision IDs and the interval that could have served stale policy. Then destroy the Terraform resources, including after a failed deployment.

```bash
make gcp-destroy
```

Review leftover Artifact Registry images, build storage, logs and KMS resources in the project. Delete a dedicated sandbox project once you no longer need it. Pausing SQL alone can leave storage and other costs.

---

[← Lesson 9A · Local Enterprise-Pattern Mesh](09a-local-enterprise-mesh.md) | [Course Map](../README.md) | [Lesson 9C · Enterprise Hardening, Chaos & Break-Glass Drills →](09c-enterprise-hardening-and-chaos.md)
