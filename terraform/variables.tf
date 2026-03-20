variable "project_id" {
  description = "GCP project ID"
  type        = string
}

variable "region" {
  description = "GCP region for Cloud Run"
  type        = string
  default     = "us-central1"
}

variable "image" {
  description = "Container image to deploy (e.g., gcr.io/PROJECT/detlint:latest)"
  type        = string
}
