# Ephemeral lab secrets flow into write-only provider fields. Private key
# material is never included in Terraform state, the image or build context.
variable "lab_material" {
  type      = map(string)
  ephemeral = true
  sensitive = true
  default   = {}
}
variable "bootstrap_version" {
  type    = number
  default = 1
}
variable "lab_member" {
  type        = string
  description = "Sandbox operator's IAM member (user:...)."
}
resource "google_sql_user" "bootstrap" {
  instance            = google_sql_database_instance.vela_pg.name
  name                = "vela_bootstrap"
  password_wo         = lookup(var.lab_material, "bootstrap", null)
  password_wo_version = var.bootstrap_version
  deletion_policy     = "ABANDON"
}
resource "google_service_account" "issuer" {
  account_id = "sa-vela-token-issuer"
}
resource "google_project_iam_member" "issuer_sql" {
  for_each = toset(["roles/cloudsql.client", "roles/cloudsql.instanceUser"])
  project  = var.project_id
  role     = each.value
  member   = "serviceAccount:${google_service_account.issuer.email}"
}
resource "google_sql_user" "issuer_iam" {
  instance = google_sql_database_instance.vela_pg.name
  name     = trimsuffix(google_service_account.issuer.email, ".gserviceaccount.com")
  type     = "CLOUD_IAM_SERVICE_ACCOUNT"
}

locals {
  db_url = "dbname=myautocontain host=/cloudsql/${google_sql_database_instance.vela_pg.connection_name}"
  runtime_secrets = {
    issuer  = ["JWT_PRIVATE_PEM"]
    control = ["CAEP_PRIVATE_PEM", "DECOY_CANARY_KEY", "DECOY_MASTER_KEY"]
    gateway = ["JWT_PUBLIC_PEM", "DECOY_CANARY_KEY"]
    decoy   = var.enable_decoy_sandbox ? ["DECOY_CANARY_KEY", "DECOY_MASTER_KEY"] : []
  }
  runtime_accounts = {
    issuer  = google_service_account.issuer.email
    control = google_service_account.control_plane.email
    gateway = google_service_account.pep_gateway.email
    decoy   = try(google_service_account.decoy_vault[0].email, "")
  }
  secret_grants = merge([for role, keys in local.runtime_secrets : {
    for key in keys : "${role}-${key}" => { role = role, key = key }
  }]...)
  clients = {
    operator = "spiffe://vela.internal/ns/ops/sa/operator"
    approver = "spiffe://vela.internal/ns/ops/sa/approver"
    worker   = "spiffe://vela.internal/ns/staging/sa/staging-worker"
  }
}
resource "google_secret_manager_secret" "runtime" {
  for_each  = toset(flatten(values(local.runtime_secrets)))
  secret_id = "vela-${lower(replace(each.key, "_", "-"))}"
  replication {
    auto {}
  }
}
resource "google_secret_manager_secret_version" "runtime" {
  for_each               = google_secret_manager_secret.runtime
  secret                 = each.value.id
  secret_data_wo         = lookup(var.lab_material, each.key, null)
  secret_data_wo_version = 1
}
resource "google_secret_manager_secret_iam_member" "runtime" {
  for_each  = local.secret_grants
  secret_id = google_secret_manager_secret.runtime[each.value.key].secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${local.runtime_accounts[each.value.role]}"
}

# Separate sandbox identities have no project privileges. The operator may
# mint their application ID tokens solely to walk through this lab.
resource "google_service_account" "client" {
  for_each   = local.clients
  account_id = "vela-lab-${each.key}"
}
resource "google_service_account_iam_member" "client_id_token" {
  for_each           = google_service_account.client
  service_account_id = each.value.name
  role               = "roles/iam.serviceAccountOpenIdTokenCreator"
  member             = var.lab_member
}
resource "google_cloud_run_v2_service_iam_member" "lab" {
  for_each = { control = google_cloud_run_v2_service.control_plane.name, gateway = google_cloud_run_v2_service.pep_gateway.name, issuer = google_cloud_run_v2_service.issuer.name }
  location = var.region
  name     = each.value
  role     = "roles/run.invoker"
  member   = var.lab_member
}
resource "google_cloud_run_v2_service_iam_member" "pep_invoke_decoy" {
  count    = var.enable_decoy_sandbox ? 1 : 0
  project  = local.effective_decoy_project
  location = var.region
  name     = google_cloud_run_v2_service.decoy_vault[0].name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.pep_gateway.email}"
}
output "issuer_url" { value = google_cloud_run_v2_service.issuer.uri }
output "db_roles" {
  value = { issuer = google_sql_user.issuer_iam.name, control = google_sql_user.control_plane_iam.name, gateway = google_sql_user.pep_gateway_iam.name }
}
