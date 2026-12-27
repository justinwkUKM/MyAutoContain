# =============================================================================
# MyAutoContain — Lesson 12 Isolated Decoy Sandbox (GCP)
# =============================================================================
# Implements MITRE D3FEND D3-DE / D3-DO / D3-DUC in Google Cloud:
#   - Single-instance capped Cloud Run decoy-vault:
#       max_instance_count=1, max_instance_request_concurrency=64,
#       cpu=1, memory=256Mi, timeout=15s
#   - Zero IAM / VPC links to production Cloud SQL or production Secret Manager
#   - Secret Manager canary secret with DATA_READ audit log -> Pub/Sub tripwire
#   - Optional Vertex AI Gemini Flash World-Pack toggle (max 1 call/root_jti,
#     <=512 tokens, per-zone quota cap, automatic HMAC fallback, NEVER raw
#     attacker input)
#   - Solo-Account Fallback: if var.decoy_project_id is empty, deploys in the
#     same project using an isolated zero-privilege `sa-decoy-vault` and
#     `env=decoy` secret labels.
# =============================================================================

locals {
  effective_decoy_project = var.decoy_project_id != "" ? var.decoy_project_id : var.project_id
}

resource "google_service_account" "decoy_vault" {
  count        = var.enable_decoy_sandbox ? 1 : 0
  project      = local.effective_decoy_project
  account_id   = "sa-decoy-vault"
  display_name = "Vela Isolated Decoy Vault (Zero Prod Privileges)"
}

# Optional Tier-2 Vertex AI Gemini Flash World-Pack generator permission.
# Guardrail: enforce <=1 call per root_jti, <=512 output tokens, and per-zone
# quota caps in control-plane; never pass raw attacker headers/bodies.
resource "google_project_iam_member" "decoy_vertex_ai_optional" {
  count   = (var.enable_decoy_sandbox && var.enable_vertex_ai_world_pack) ? 1 : 0
  project = local.effective_decoy_project
  role    = "roles/aiplatform.user"
  member  = "serviceAccount:${google_service_account.control_plane.email}"
}

resource "google_cloud_run_v2_service" "decoy_vault" {
  count    = var.enable_decoy_sandbox ? 1 : 0
  project  = local.effective_decoy_project
  name     = "vela-decoy-vault"
  location = var.region
  ingress  = "INGRESS_TRAFFIC_INTERNAL_ONLY"

  deletion_protection = false
  depends_on          = [google_secret_manager_secret_iam_member.runtime]
  template {
    service_account                  = google_service_account.decoy_vault[0].email
    max_instance_request_concurrency = 64
    timeout                          = "15s"

    # Hard single-instance cap prevents wallet-drain DoS under attacker floods
    scaling {
      min_instance_count = 0
      max_instance_count = 1
    }

    containers {
      image   = var.container_image
      command = ["python3", "decoy_service.py"]
      env {
        name  = "SERVICE_NAME"
        value = "decoy-vault"
      }
      env {
        name  = "CRITICAL_TIER"
        value = "false"
      }
      dynamic "env" {
        for_each = toset(local.runtime_secrets["decoy"])
        content {
          name = env.value
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.runtime[env.value].secret_id
              version = google_secret_manager_secret_version.runtime[env.value].version
            }
          }
        }
      }
      resources {
        cpu_idle = true
        limits = {
          cpu    = "1"
          memory = "256Mi"
        }
      }
    }
  }
}

# Canary Secret in Secret Manager (triggers DATA_READ audit log on replay)
resource "google_secret_manager_secret" "canary_secret" {
  count     = var.enable_decoy_sandbox ? 1 : 0
  project   = local.effective_decoy_project
  secret_id = "vela-canary-fulfillment-db-ro"
  labels = {
    env  = "decoy"
    role = "canary-tripwire"
  }
  replication {
    auto {}
  }
}

resource "google_pubsub_topic" "canary_tripwire_alerts" {
  count   = var.enable_decoy_sandbox ? 1 : 0
  project = local.effective_decoy_project
  name    = "vela-canary-tripwire-alerts"
}

resource "google_logging_project_sink" "canary_access_sink" {
  count       = var.enable_decoy_sandbox ? 1 : 0
  project     = local.effective_decoy_project
  name        = "vela-canary-secret-data-read-sink"
  destination = "pubsub.googleapis.com/${google_pubsub_topic.canary_tripwire_alerts[0].id}"
  filter      = <<-EOT
    protoPayload.serviceName="secretmanager.googleapis.com"
    AND protoPayload.methodName="google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion"
    AND protoPayload.resourceName:"vela-canary-"
  EOT

  unique_writer_identity = true
}

resource "google_pubsub_topic_iam_member" "sink_publisher" {
  count   = var.enable_decoy_sandbox ? 1 : 0
  project = local.effective_decoy_project
  topic   = google_pubsub_topic.canary_tripwire_alerts[0].name
  role    = "roles/pubsub.publisher"
  member  = google_logging_project_sink.canary_access_sink[0].writer_identity
}
