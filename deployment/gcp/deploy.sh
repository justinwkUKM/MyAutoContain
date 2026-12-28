#!/usr/bin/env bash
# =============================================================================
# MyAutoContain — Google Cloud (GCP) Ephemeral Lab Deploy Script (Lesson 9B/9C)
# =============================================================================
# Billable sandbox. A billing alert does not cap spending.
# Always run ./deployment/gcp/destroy.sh when finished!
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ID="${GCP_PROJECT_ID:-${1:-}}"
REGION="${GCP_REGION:-${2:-us-central1}}"
ADMIN_PRINCIPAL="${GCP_ADMIN_PRINCIPAL:-}"
BILLING_ACCOUNT_ID="${GCP_BILLING_ACCOUNT_ID:-}"

if [[ -z "${PROJECT_ID}" || -z "${ADMIN_PRINCIPAL}" ]]; then
    echo "Usage: GCP_PROJECT_ID=<id> GCP_ADMIN_PRINCIPAL='principal://goog/subject/you@example.com' [GCP_BILLING_ACCOUNT_ID=<id>] $0" >&2
    exit 1
fi

for tool in terraform cloud-sql-proxy python3 gcloud; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }
done
python3 -c 'import psycopg, cryptography'
LAB_MEMBER="${GCP_LAB_MEMBER:-user:$(gcloud config get-value account)}"
BUILD_DIR="$(mktemp -d)"
trap 'rm -rf "$BUILD_DIR"' EXIT
# Stage a minimal, credential-free build context. Never upload the project tree.
mkdir -p "$BUILD_DIR/deployment/services" "$BUILD_DIR/scripts"
cp "$SCRIPT_DIR"/../services/*.py "$SCRIPT_DIR"/../services/requirements.txt "$BUILD_DIR/deployment/services/"
cp "$SCRIPT_DIR/../services/Dockerfile" "$BUILD_DIR/Dockerfile"
cp "$SCRIPT_DIR/../../scripts/decoy_vault.py" "$BUILD_DIR/scripts/"
echo "[gcp-deploy] Enabling required GCP APIs in ${PROJECT_ID}..."
gcloud services enable \
    cloudbuild.googleapis.com \
    cloudresourcemanager.googleapis.com \
    iamcredentials.googleapis.com \
    billingbudgets.googleapis.com \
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
IMAGE_URI="${REGION}-docker.pkg.dev/${PROJECT_ID}/${REPO_NAME}/vela-services:lab-$(date +%s)"

if ! gcloud artifacts repositories describe "${REPO_NAME}" --location="${REGION}" --project="${PROJECT_ID}" --quiet >/dev/null 2>&1; then
    echo "[gcp-deploy] Creating Artifact Registry repository ${REPO_NAME}..."
    for attempt in 1 2 3; do
        if gcloud artifacts repositories create "${REPO_NAME}" \
            --repository-format=docker \
            --location="${REGION}" \
            --project="${PROJECT_ID}" \
            --quiet; then
            break
        fi
        if [[ "${attempt}" -eq 3 ]]; then
            echo "[gcp-deploy] Artifact Registry creation failed after 3 attempts." >&2
            exit 1
        fi
        echo "[gcp-deploy] Artifact Registry API still propagating; retrying in 15s (attempt ${attempt}/3)..." >&2
        sleep 15
    done
fi

echo "[gcp-deploy] Building & pushing container image via Cloud Build..."
for attempt in 1 2 3; do
    if gcloud builds submit "$BUILD_DIR" \
        --tag="${IMAGE_URI}" \
        --project="${PROJECT_ID}"; then
        break
    fi
    if [[ "${attempt}" -eq 3 ]]; then
        echo "[gcp-deploy] Cloud Build failed after 3 attempts." >&2
        exit 1
    fi
    echo "[gcp-deploy] Cloud Build API may still be propagating; retrying in 15s (attempt ${attempt}/3)..." >&2
    sleep 15
done

echo "[gcp-deploy] Applying Terraform stack..."
cd "${SCRIPT_DIR}"
terraform init -input=false
terraform validate
TF_VAR_lab_material="$(python3 bootstrap.py material)"
export TF_VAR_lab_material
terraform apply -input=false -auto-approve \
    -var="lab_member=${LAB_MEMBER}" \
    -var="bootstrap_version=$(date +%s)" \
    -var="project_id=${PROJECT_ID}" \
    -var="region=${REGION}" \
    -var="container_image=${IMAGE_URI}" \
    -var="admin_principal=${ADMIN_PRINCIPAL}" \
    -var="billing_account_id=${BILLING_ACCOUNT_ID}"

python3 bootstrap.py initialize
unset TF_VAR_lab_material
echo "[gcp-deploy] Done. Remember to run ./deployment/gcp/destroy.sh after your lab session."
