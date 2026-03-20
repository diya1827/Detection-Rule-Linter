output "service_url" {
  description = "URL of the deployed DetLint web app"
  value       = google_cloud_run_v2_service.detlint.uri
}

output "artifact_registry" {
  description = "Docker registry path for pushing images"
  value       = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.detlint.repository_id}"
}
