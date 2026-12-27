# =============================================================================
# MyAutoContain — Google Cloud (GCP) Terraform Variables
# Covers Lessons 9B, 9C, and 12 (Isolated Decoy Sandbox)
# =============================================================================

variable "project_id" {
  description = "Primary GCP project ID for Vela Fulfillment containment lab."
  type        = string
}

variable "region" {
  description = "GCP region for Cloud Run, Cloud SQL, VPC subnet, and KMS."
  type        = string
  default     = "us-central1"
}

variable "container_image" {
  description = "Artifact Registry image URI built from deployment/services/Dockerfile."
  type        = string
}

variable "admin_principal" {
  description = "Admin principal exempted from IAM v2 Deny Policies (e.g. principal://goog/subject/you@example.com)."
  type        = string
}

variable "billing_account_id" {
  description = "Optional GCP Billing Account ID to attach a 5-unit lab budget alert."
  type        = string
  default     = ""
}

variable "billing_currency_code" {
  description = "Optional ISO-4217 currency code for the billing budget (empty = billing account's native currency)."
  type        = string
  default     = ""
}

variable "kms_protection_level" {
  description = "Cloud KMS key protection level: SOFTWARE ($0.06/mo default) or HSM ($2.50/mo enterprise toggle)."
  type        = string
  default     = "SOFTWARE"

  validation {
    condition     = contains(["SOFTWARE", "HSM"], var.kms_protection_level)
    error_message = "kms_protection_level must be SOFTWARE or HSM."
  }
}

variable "enable_iam_deny_policy" {
  description = "Enable project-level IAM v2 Deny Policy template (Lesson 4/9C)."
  type        = bool
  default     = false
}

variable "enable_vpc_sc" {
  description = "Enable VPC Service Controls Dry-Run perimeter (requires a GCP Organization; leave false for solo-account fallback)."
  type        = bool
  default     = false
}

variable "access_policy_id" {
  description = "Access Context Manager Policy ID (required only when enable_vpc_sc = true)."
  type        = string
  default     = ""
}

variable "project_number" {
  description = "Numeric GCP project number (required only when enable_vpc_sc = true)."
  type        = string
  default     = ""
}

variable "enable_decoy_sandbox" {
  description = "Deploy Lesson 12 single-instance capped decoy-vault + Secret Manager canary tripwire."
  type        = bool
  default     = true
}

variable "decoy_project_id" {
  description = "Optional separate GCP project ID for isolated decoy-vault (empty = solo-account same-project zero-privilege fallback)."
  type        = string
  default     = ""
}

variable "enable_vertex_ai_world_pack" {
  description = "Optional toggle to grant decoy world-pack generator Vertex AI Gemini Flash access (max 1 call/root_jti, <=512 tokens)."
  type        = bool
  default     = false
}
