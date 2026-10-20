variable "project_id" {
  description = "GCP project that holds the signing key, bucket and identity federation."
  type        = string
  default     = "trust-list-c2pa-dev"
}

variable "location" {
  description = "Location for the KMS key ring and the bucket. 'us' is a multi-region that Cloud HSM supports."
  type        = string
  default     = "us"
}

variable "github_repository" {
  description = "owner/name of the repo allowed to sign and publish."
  type        = string
  default     = "Cognitive-Proof/c2pa-trust-list-dev"
}

variable "github_repository_id" {
  description = "Numeric GitHub repo ID. Pinning the ID, not just the name, stops a deleted-and-recreated repo with the same name from inheriting access."
  type        = string
  default     = "1427197316"
}

variable "github_environment" {
  description = "GitHub Actions environment the publish job must run in (required reviewers are configured on it)."
  type        = string
  default     = "production"
}

variable "bucket_name" {
  description = "Public bucket that serves the lists."
  type        = string
  default     = "trust-list-c2pa-dev-lists"
}

variable "manage_org_policy_overrides" {
  description = <<-EOT
    Set true if the organization enforces public access prevention or domain-restricted sharing
    (Google's default for newer orgs), which would block the public bucket. Needs roles/orgpolicy.policyAdmin.
  EOT
  type        = bool
  default     = false
}
