terraform {
  required_version = ">= 1.9"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 8.7"
    }
  }

  # Dev: local state (gitignored). For production, move to a GCS backend.
}

provider "google" {
  project = var.project_id

  # Some APIs (e.g. Org Policy) need a quota project when using user ADC.
  billing_project       = var.project_id
  user_project_override = true
}
