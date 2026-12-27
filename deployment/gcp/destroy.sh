#!/usr/bin/env bash
# =============================================================================
# MyAutoContain — Google Cloud (GCP) Teardown & Cloud SQL Pause Script
# =============================================================================
# Usage:
#   GCP_PROJECT_ID=<id> GCP_ADMIN_PRINCIPAL=<principal> ./deployment/gcp/destroy.sh
#   GCP_PROJECT_ID=<id> ./deployment/gcp/destroy.sh --pause-sql-only
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ID="${GCP_PROJECT_ID:-}"
REGION="${GCP_REGION:-us-central1}"
ADMIN_PRINCIPAL="${GCP_ADMIN_PRINCIPAL:-principal://goog/subject/placeholder@example.com}"
MODE="${1:-}"

if [[ -z "${PROJECT_ID}" ]]; then
    echo "ERROR: Set GCP_PROJECT_ID before running $0." >&2
    exit 1
fi

if [[ "${MODE}" == "--pause-sql-only" ]]; then
    echo "[gcp-destroy] Pausing Cloud SQL instance vela-autocontain-pg17 (activation-policy=NEVER)..."
    gcloud sql instances patch vela-autocontain-pg17 \
        --activation-policy=NEVER \
        --project="${PROJECT_ID}"
    echo "[gcp-destroy] Cloud SQL paused. Storage and other costs can continue."
    exit 0
fi

REPO_NAME="vela-autocontain"
IMAGE_URI="${REGION}-docker.pkg.dev/${PROJECT_ID}/${REPO_NAME}/vela-services:latest"

echo "[gcp-destroy] Running terraform destroy..."
cd "${SCRIPT_DIR}"
LAB_MEMBER="${GCP_LAB_MEMBER:-user:$(gcloud config get-value account)}"
terraform destroy -input=false -auto-approve \
    -var="lab_member=${LAB_MEMBER}" \
    -var="project_id=${PROJECT_ID}" \
    -var="region=${REGION}" \
    -var="container_image=${IMAGE_URI}" \
    -var="admin_principal=${ADMIN_PRINCIPAL}"

echo "[gcp-destroy] All Terraform-managed resources destroyed."
