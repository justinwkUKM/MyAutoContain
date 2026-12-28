# =============================================================================
# MyAutoContain — Google Cloud (GCP) Sandbox Reference (Lessons 9B & 9C)
# =============================================================================
# Primitives:
#   - VPC + Subnet with Private Google Access ($0 idle Direct VPC Egress)
#   - Cloud SQL PostgreSQL 17 (db-f1-micro, IAM DB Auth, zero static DB keys)
#   - Cloud Run: control-plane, pep-gateway (CAEP_MODE=poll <=2s TTL),
#                svc-orders & svc-billing (--ingress=internal, private)
#   - Secret Manager with DATA_READ audit logs enabled
#   - Cloud KMS EC_SIGN_P256_SHA256 (SOFTWARE default; HSM enterprise toggle)
#   - IAM v2 Deny Policy with exceptionPrincipals (admin + svc-billing)
#   - VPC-SC Dry-Run Perimeter (org-gated; solo-account fallback by default)
#   - Optional $5 Billing Budget Alert
# =============================================================================

terraform {
  required_version = ">= 1.11.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 8.12"
    }
    google-beta = {
      source  = "hashicorp/google-beta"
      version = "~> 8.12"
    }
  }
}

provider "google" {
  project               = var.project_id
  region                = var.region
  user_project_override = true
  billing_project       = var.project_id
}

provider "google-beta" {
  project               = var.project_id
  region                = var.region
  user_project_override = true
  billing_project       = var.project_id
}

# -----------------------------------------------------------------------------
# 1. Networking: VPC + Subnet with Private Google Access (Direct VPC Egress)
# Avoids legacy Serverless VPC Access connectors (~$15+/mo idle).
# -----------------------------------------------------------------------------
resource "google_compute_network" "vela_vpc" {
  name                    = "vela-containment-vpc"
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "vela_subnet" {
  name                     = "vela-containment-subnet"
  ip_cidr_range            = "10.42.0.0/24"
  region                   = var.region
  network                  = google_compute_network.vela_vpc.id
  private_ip_google_access = true
}

# Cloud NAT allows pep-gateway (egress = ALL_TRAFFIC for internal-only Cloud Run
# backends) to reach the Cloud SQL Auth Proxy endpoint without a Private IP PSA setup.
resource "google_compute_router" "vela_router" {
  name    = "vela-containment-router"
  region  = var.region
  network = google_compute_network.vela_vpc.id
}

resource "google_compute_router_nat" "vela_nat" {
  name                               = "vela-containment-nat"
  router                             = google_compute_router.vela_router.name
  region                             = var.region
  nat_ip_allocate_option             = "AUTO_ONLY"
  source_subnetwork_ip_ranges_to_nat = "ALL_SUBNETWORKS_ALL_IP_RANGES"
}

# -----------------------------------------------------------------------------
# 2. Least-Privilege Workload Service Accounts
# -----------------------------------------------------------------------------
resource "google_service_account" "control_plane" {
  account_id   = "sa-vela-control-plane"
  display_name = "Vela Control Plane (engine_writer)"
}

resource "google_service_account" "pep_gateway" {
  account_id   = "sa-vela-pep-gateway"
  display_name = "Vela PEP Gateway (pep_reader)"
}

resource "google_service_account" "svc_orders" {
  account_id   = "sa-vela-svc-orders"
  display_name = "Vela Orders Backend"
}

resource "google_service_account" "svc_billing" {
  account_id   = "sa-vela-svc-billing"
  display_name = "Vela Billing Backend (critical_tier=true)"
}

# Cloud SQL Client & IAM Instance User permissions (zero static DB passwords)
resource "google_project_iam_member" "control_plane_sql" {
  for_each = toset(["roles/cloudsql.client", "roles/cloudsql.instanceUser"])
  project  = var.project_id
  role     = each.value
  member   = "serviceAccount:${google_service_account.control_plane.email}"
}

resource "google_project_iam_member" "pep_gateway_sql" {
  for_each = toset(["roles/cloudsql.client", "roles/cloudsql.instanceUser"])
  project  = var.project_id
  role     = each.value
  member   = "serviceAccount:${google_service_account.pep_gateway.email}"
}

# -----------------------------------------------------------------------------
# 3. Cloud SQL PostgreSQL 17 (db-f1-micro, IAM DB Auth enabled)
# Production note: disable ipv4_enabled in favor of Private IP (PSA/PSC).
# -----------------------------------------------------------------------------
resource "google_sql_database_instance" "vela_pg" {
  name                = "vela-autocontain-pg17"
  database_version    = "POSTGRES_17"
  region              = var.region
  deletion_protection = false

  settings {
    tier              = "db-f1-micro"
    edition           = "ENTERPRISE"
    availability_type = "ZONAL"

    database_flags {
      name  = "cloudsql.iam_authentication"
      value = "on"
    }

    ip_configuration {
      ipv4_enabled = true
      ssl_mode     = "ENCRYPTED_ONLY"
    }
  }
}

resource "google_sql_database" "myautocontain" {
  name     = "myautocontain"
  instance = google_sql_database_instance.vela_pg.name
}

resource "google_sql_user" "control_plane_iam" {
  name     = trimsuffix(google_service_account.control_plane.email, ".gserviceaccount.com")
  instance = google_sql_database_instance.vela_pg.name
  type     = "CLOUD_IAM_SERVICE_ACCOUNT"
}

resource "google_sql_user" "pep_gateway_iam" {
  name     = trimsuffix(google_service_account.pep_gateway.email, ".gserviceaccount.com")
  instance = google_sql_database_instance.vela_pg.name
  type     = "CLOUD_IAM_SERVICE_ACCOUNT"
}

# -----------------------------------------------------------------------------
# 4. Secret Manager (replaces local vault) + Mandatory DATA_READ Audit Logs
# -----------------------------------------------------------------------------
resource "google_project_iam_audit_config" "secretmanager_data_read" {
  project = var.project_id
  service = "secretmanager.googleapis.com"
  audit_log_config {
    log_type = "DATA_READ"
  }
  audit_log_config {
    log_type = "ADMIN_READ"
  }
}

resource "google_secret_manager_secret" "billing_rotation_key" {
  secret_id = "vela-billing-rotation-key"
  replication {
    auto {}
  }
}

resource "google_secret_manager_secret_iam_member" "billing_secret_access" {
  secret_id = google_secret_manager_secret.billing_rotation_key.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.svc_billing.email}"
}

# -----------------------------------------------------------------------------
# 5. Cloud KMS (EC_SIGN_P256_SHA256) — Software default ($0.06/mo) or HSM toggle
# -----------------------------------------------------------------------------
resource "google_kms_key_ring" "vela_keyring" {
  name     = "vela-containment-ring"
  location = var.region
}

resource "google_kms_crypto_key" "break_glass_signer" {
  name     = "vela-break-glass-es256"
  key_ring = google_kms_key_ring.vela_keyring.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm        = "EC_SIGN_P256_SHA256"
    protection_level = var.kms_protection_level
  }
}

# -----------------------------------------------------------------------------
# 6. Cloud Run Services (Private Internal Backends + Direct VPC Egress PEP)
# -----------------------------------------------------------------------------
resource "google_cloud_run_v2_service" "svc_orders" {
  name     = "vela-svc-orders"
  location = var.region
  ingress  = "INGRESS_TRAFFIC_INTERNAL_ONLY"

  deletion_protection = false
  template {
    service_account = google_service_account.svc_orders.email
    scaling {
      min_instance_count = 0
      max_instance_count = 2
    }
    containers {
      image   = var.container_image
      command = ["python3", "backends.py"]
      env {
        name  = "SERVICE_NAME"
        value = "svc-orders"
      }
      env {
        name  = "CRITICAL_TIER"
        value = "false"
      }
      resources {
        cpu_idle = true
        limits   = { cpu = "1", memory = "256Mi" }
      }
    }
  }
}

resource "google_cloud_run_v2_service" "svc_billing" {
  name     = "vela-svc-billing"
  location = var.region
  ingress  = "INGRESS_TRAFFIC_INTERNAL_ONLY"

  deletion_protection = false
  template {
    service_account = google_service_account.svc_billing.email
    scaling {
      min_instance_count = 0
      max_instance_count = 2
    }
    containers {
      image   = var.container_image
      command = ["python3", "backends.py"]
      env {
        name  = "SERVICE_NAME"
        value = "svc-billing"
      }
      env {
        name  = "CRITICAL_TIER"
        value = "true"
      }
      resources {
        cpu_idle = true
        limits   = { cpu = "1", memory = "256Mi" }
      }
    }
  }
}

# Only pep-gateway may invoke internal backends
resource "google_cloud_run_v2_service_iam_member" "pep_invoke_orders" {
  location = var.region
  name     = google_cloud_run_v2_service.svc_orders.name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.pep_gateway.email}"
}

resource "google_cloud_run_v2_service_iam_member" "pep_invoke_billing" {
  location = var.region
  name     = google_cloud_run_v2_service.svc_billing.name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.pep_gateway.email}"
}

resource "google_cloud_run_v2_service" "control_plane" {
  name     = "vela-control-plane"
  location = var.region
  ingress  = "INGRESS_TRAFFIC_ALL"

  depends_on          = [google_secret_manager_secret_iam_member.runtime]
  deletion_protection = false
  template {
    service_account = google_service_account.control_plane.email
    scaling {
      min_instance_count = 0
      max_instance_count = 2
    }
    vpc_access {
      network_interfaces {
        network    = google_compute_network.vela_vpc.name
        subnetwork = google_compute_subnetwork.vela_subnet.name
      }
      egress = "PRIVATE_RANGES_ONLY"
    }
    volumes {
      name = "cloudsql"
      cloud_sql_instance {
        instances = [google_sql_database_instance.vela_pg.connection_name]
      }
    }
    containers {
      image   = var.container_image
      command = ["python3", "control_plane.py"]
      volume_mounts {
        name       = "cloudsql"
        mount_path = "/cloudsql"
      }
      env {
        name  = "DATABASE_URL"
        value = local.db_url
      }
      dynamic "env" {
        for_each = toset(local.runtime_secrets["control"])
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
      env {
        name  = "PGUSER"
        value = google_sql_user.control_plane_iam.name
      }
      env {
        name  = "VELA_AUDIENCE"
        value = "https://vela.internal/${var.project_id}/control"
      }
      env {
        name  = "VELA_SUBJECTS"
        value = jsonencode({ for role, account in google_service_account.client : account.unique_id => local.clients[role] if role != "worker" })
      }
      resources {
        cpu_idle = true
        limits   = { cpu = "1", memory = "256Mi" }
      }
    }
  }
}

resource "google_cloud_run_v2_service" "issuer" {
  name     = "vela-token-issuer"
  location = var.region
  ingress  = "INGRESS_TRAFFIC_ALL"

  depends_on          = [google_secret_manager_secret_iam_member.runtime]
  deletion_protection = false
  template {
    service_account = google_service_account.issuer.email
    scaling {
      min_instance_count = 0
      max_instance_count = 2
    }
    vpc_access {
      network_interfaces {
        network    = google_compute_network.vela_vpc.name
        subnetwork = google_compute_subnetwork.vela_subnet.name
      }
      egress = "PRIVATE_RANGES_ONLY"
    }
    volumes {
      name = "cloudsql"
      cloud_sql_instance {
        instances = [google_sql_database_instance.vela_pg.connection_name]
      }
    }
    containers {
      image   = var.container_image
      command = ["python3", "token_issuer.py"]
      volume_mounts {
        name       = "cloudsql"
        mount_path = "/cloudsql"
      }
      env {
        name  = "DATABASE_URL"
        value = local.db_url
      }
      dynamic "env" {
        for_each = toset(local.runtime_secrets["issuer"])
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
      env {
        name  = "PGUSER"
        value = google_sql_user.issuer_iam.name
      }
      env {
        name  = "VELA_AUDIENCE"
        value = "https://vela.internal/${var.project_id}/issuer"
      }
      env {
        name  = "VELA_SUBJECTS"
        value = jsonencode({ for role, account in google_service_account.client : account.unique_id => local.clients[role] if role == "worker" })
      }
      resources {
        cpu_idle = true
        limits   = { cpu = "1", memory = "256Mi" }
      }
    }
  }
}

resource "google_cloud_run_v2_service" "pep_gateway" {
  name     = "vela-pep-gateway"
  location = var.region
  ingress  = "INGRESS_TRAFFIC_ALL"

  depends_on          = [google_secret_manager_secret_iam_member.runtime]
  deletion_protection = false
  template {
    service_account = google_service_account.pep_gateway.email
    scaling {
      min_instance_count = 0
      max_instance_count = 2
    }
    vpc_access {
      network_interfaces {
        network    = google_compute_network.vela_vpc.name
        subnetwork = google_compute_subnetwork.vela_subnet.name
      }
      egress = "ALL_TRAFFIC"
    }
    volumes {
      name = "cloudsql"
      cloud_sql_instance {
        instances = [google_sql_database_instance.vela_pg.connection_name]
      }
    }
    containers {
      image   = var.container_image
      command = ["python3", "pep_gateway.py"]
      volume_mounts {
        name       = "cloudsql"
        mount_path = "/cloudsql"
      }
      env {
        name  = "CAEP_MODE"
        value = "poll"
      }
      env {
        name  = "CAEP_POLL_TTL_SECONDS"
        value = "2.0"
      }
      env {
        name  = "DATABASE_URL"
        value = local.db_url
      }
      env {
        name  = "UPSTREAM_SVC_ORDERS"
        value = google_cloud_run_v2_service.svc_orders.uri
      }
      env {
        name  = "UPSTREAM_SVC_BILLING"
        value = google_cloud_run_v2_service.svc_billing.uri
      }
      dynamic "env" {
        for_each = toset(local.runtime_secrets["gateway"])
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
      env {
        name  = "PGUSER"
        value = google_sql_user.pep_gateway_iam.name
      }
      env {
        name  = "UPSTREAM_DECOY_VAULT"
        value = try(google_cloud_run_v2_service.decoy_vault[0].uri, "")
      }
      resources {
        cpu_idle = true
        limits   = { cpu = "1", memory = "256Mi" }
      }
    }
  }
}

# -----------------------------------------------------------------------------
# 7. IAM v2 Deny Policy (Lesson 4/9C) with Admin & svc-billing Exceptions
# -----------------------------------------------------------------------------
resource "google_iam_deny_policy" "contain_secret_exfil" {
  count        = var.enable_iam_deny_policy ? 1 : 0
  provider     = google-beta
  parent       = urlencode("cloudresourcemanager.googleapis.com/projects/${var.project_id}")
  name         = "vela-contain-secret-access"
  display_name = "Vela Bounded Containment — Deny Secret Access (Exempts Admin & svc-billing)"

  rules {
    description = "Block non-critical compromised workloads from reading Secret Manager versions."
    deny_rule {
      denied_principals = [
        "principal://iam.googleapis.com/projects/-/serviceAccounts/${google_service_account.client["worker"].email}"
      ]
      exception_principals = [
        var.admin_principal,
        "principal://iam.googleapis.com/projects/-/serviceAccounts/${google_service_account.svc_billing.email}",
        "principal://iam.googleapis.com/projects/-/serviceAccounts/${google_service_account.control_plane.email}",
      ]
      denied_permissions = [
        "secretmanager.googleapis.com/versions.access"
      ]
    }
  }
}

# -----------------------------------------------------------------------------
# 8. VPC-SC Dry-Run Perimeter (Requires GCP Organization; Solo-Account Fallback)
# -----------------------------------------------------------------------------
resource "google_access_context_manager_service_perimeter" "vela_dry_run" {
  count          = var.enable_vpc_sc ? 1 : 0
  parent         = "accessPolicies/${var.access_policy_id}"
  name           = "accessPolicies/${var.access_policy_id}/servicePerimeters/vela_containment_dry_run"
  title          = "Vela Containment Dry-Run Perimeter"
  perimeter_type = "PERIMETER_TYPE_REGULAR"

  use_explicit_dry_run_spec = true
  spec {
    resources = ["projects/${var.project_number}"]
    restricted_services = [
      "secretmanager.googleapis.com",
      "sqladmin.googleapis.com",
    ]
  }
}

# -----------------------------------------------------------------------------
# 9. Mandatory $5 Lab Billing Budget Alert
# -----------------------------------------------------------------------------
resource "google_billing_budget" "lab_cost_guardrail" {
  count           = var.billing_account_id != "" ? 1 : 0
  billing_account = var.billing_account_id
  display_name    = "MyAutoContain $5 Lab Safety Guardrail"

  budget_filter {
    projects = ["projects/${data.google_project.lab.number}"]
  }

  amount {
    specified_amount {
      currency_code = var.billing_currency_code != "" ? var.billing_currency_code : null
      units         = "5"
    }
  }

  threshold_rules {
    threshold_percent = 0.5
  }
  threshold_rules {
    threshold_percent = 0.9
  }
  threshold_rules {
    threshold_percent = 1.0
  }
}

data "google_project" "lab" { project_id = var.project_id }
