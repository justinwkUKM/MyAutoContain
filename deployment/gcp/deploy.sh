#!/usr/bin/env bash
# =============================================================================
# MyAutoContain — Google Cloud (GCP) Ephemeral Lab Deploy Script (Lesson 9B/9C)
# =============================================================================
# Estimated 4-hour lab cost: ~$0.25-$0.50 (under $5 budget guardrail).
# Always run ./deployment/gcp/destroy.sh when finished!
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ID="${GCP_PROJECT_ID:-}"
REGION="${GCP_REGION:-us-central1}"
ADMIN_PRINCIPAL="${GCP_ADMIN_PRINCIPAL:-}"
BILLING_ACCOUNT_ID="${GCP_BILLING_ACCOUNT_ID:-}"

if [[ -z "${PROJECT_ID}" || -z "${ADMIN_PRINCIPAL}" ]]; then
    echo "Usage: GCP_PROJECT_ID=<id> GCP_ADMIN_PRINCIPAL='principal://goog/subject/you@example.com' [GCP_BILLING_ACCOUNT_ID=<id>] $0" >&2
    exit 1
fi

echo "[gcp-deploy] Enabling required GCP APIs in ${PROJECT_ID}..."
gcloud services enable \
    run.googleapis.com \
    sqladmin.googleapis.com \
    secretmanager.googleapis.com \
    cloudkms.googleapis.com \
    artifactregistry.googleapis.com \
    compute.googleapis.com \
    logging.googleapis.com \
    pubsub.googleapis.com \
    iam.googleapis.com \
    --project="${PROJECT_ID}"

REPO_NAME="vela-autocontain"
IMAGE_URI="${REGION}-docker.pkg.dev/${PROJECT_ID}/${REPO_NAME}/vela-services:latest"

if ! gcloud artifacts repositories describe "${REPO_NAME}" --location="${REGION}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    echo "[gcp-deploy] Creating Artifact Registry repository ${REPO_NAME}..."
    gcloud artifacts repositories create "${REPO_NAME}" \
        --repository-format=docker \
        --location="${REGION}" \
        --project="${PROJECT_ID}"
fi

echo "[gcp-deploy] Building & pushing container image via Cloud Build..."
gcloud builds submit "${SCRIPT_DIR}/../services" \
    --tag="${IMAGE_URI}" \
    --project="${PROJECT_ID}"

echo "[gcp-deploy] Applying Terraform stack..."
cd "${SCRIPT_DIR}"
terraform init -upgrade
terraform apply -auto-approve \
    -var="project_id=${PROJECT_ID}" \
    -var="region=${REGION}" \
    -var="container_image=${IMAGE_URI}" \
    -var="admin_principal=${ADMIN_PRINCIPAL}" \
    -var="billing_account_id=${BILLING_ACCOUNT_ID}"

echo "[gcp-deploy] Done. Remember to run ./deployment/gcp/destroy.sh after your lab session."
