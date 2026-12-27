output "pep_gateway_url" {
  description = "External HTTPS URL of the Vela PEP Gateway Cloud Run service."
  value       = google_cloud_run_v2_service.pep_gateway.uri
}

output "control_plane_url" {
  description = "IAM-protected URL of the Vela Control Plane Cloud Run service."
  value       = google_cloud_run_v2_service.control_plane.uri
}

output "svc_orders_url" {
  description = "Internal-only URL of svc-orders (direct public bypass returns 403)."
  value       = google_cloud_run_v2_service.svc_orders.uri
}

output "svc_billing_url" {
  description = "Internal-only URL of svc-billing (critical_tier=true)."
  value       = google_cloud_run_v2_service.svc_billing.uri
}

output "cloud_sql_connection_name" {
  description = "Cloud SQL Postgres 17 instance connection name (IAM DB Auth enabled)."
  value       = google_sql_database_instance.vela_pg.connection_name
}

output "kms_break_glass_key_id" {
  description = "Cloud KMS EC_SIGN_P256_SHA256 key ID for signed break-glass overrides."
  value       = google_kms_crypto_key.break_glass_signer.id
}

output "decoy_vault_url" {
  description = "Internal URL of the single-instance capped Lesson 12 decoy-vault."
  value       = var.enable_decoy_sandbox ? google_cloud_run_v2_service.decoy_vault[0].uri : ""
}
