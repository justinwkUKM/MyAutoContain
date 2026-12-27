# No Google credentials, provisioned resources or API calls.
mock_provider "google" {}
mock_provider "google-beta" {}

variables {
  project_id      = "example-lab-123456"
  container_image = "us-central1-docker.pkg.dev/example-lab-123456/lab/services:test"
  admin_principal = "principal://goog/subject/example@example.com"
  lab_member      = "user:example@example.com"
  lab_material = {
    JWT_PRIVATE_PEM  = "mock"
    JWT_PUBLIC_PEM   = "mock"
    CAEP_PRIVATE_PEM = "mock"
    DECOY_CANARY_KEY = "mock"
    DECOY_MASTER_KEY = "mock"
    bootstrap        = "mock"
  }
}
run "sandbox" {
  command = plan
  assert {
    condition     = google_cloud_run_v2_service.decoy_vault[0].template[0].containers[0].command[1] == "decoy_service.py"
    error_message = "The cloud decoy must run the isolated decoy adapter."
  }
  assert {
    condition     = google_cloud_run_v2_service.svc_billing.ingress == "INGRESS_TRAFFIC_INTERNAL_ONLY" && google_cloud_run_v2_service.svc_orders.ingress == "INGRESS_TRAFFIC_INTERNAL_ONLY"
    error_message = "The lab backends must stay internal."
  }
  assert {
    condition     = !contains(local.runtime_secrets.gateway, "JWT_PRIVATE_PEM") && !contains(local.runtime_secrets.decoy, "JWT_PRIVATE_PEM")
    error_message = "Only the issuer should see the private token signing key."
  }
  assert {
    condition     = google_cloud_run_v2_service.pep_gateway.template[0].containers[0].resources[0].cpu_idle && google_cloud_run_v2_service.decoy_vault[0].template[0].containers[0].resources[0].cpu_idle
    error_message = "256Mi Cloud Run services must set cpu_idle = true (request-based CPU allocation)."
  }
}
run "without_decoy" {
  command = plan
  variables {
    enable_decoy_sandbox = false
  }
  assert {
    condition     = length(google_cloud_run_v2_service.decoy_vault) == 0 && length(google_cloud_run_v2_service_iam_member.pep_invoke_decoy) == 0
    error_message = "No dangling decoy infrastructure or invoker bindings."
  }
}
