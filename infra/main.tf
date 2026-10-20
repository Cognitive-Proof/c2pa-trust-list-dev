locals {
  services = [
    "cloudkms.googleapis.com",
    "iam.googleapis.com",
    "iamcredentials.googleapis.com",
    "sts.googleapis.com",
    "storage.googleapis.com",
    "orgpolicy.googleapis.com",
  ]
}

resource "google_project_service" "enabled" {
  for_each           = toset(local.services)
  service            = each.value
  disable_on_destroy = false
}

data "google_project" "this" {}

# --- Signing key (HSM) -------------------------------------------------------

resource "google_kms_key_ring" "trust_list" {
  name       = "trust-list"
  location   = var.location
  depends_on = [google_project_service.enabled]
}

resource "google_kms_crypto_key" "list_signer" {
  name     = "list-signer"
  key_ring = google_kms_key_ring.trust_list.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm        = "EC_SIGN_P384_SHA384"
    protection_level = "HSM"
  }

  # Key rings and keys can't be deleted in GCP, only their versions destroyed.
  # Guard against an accidental `terraform destroy` scheduling version destruction.
  lifecycle {
    prevent_destroy = true
  }
}

data "google_kms_crypto_key_version" "list_signer" {
  crypto_key = google_kms_crypto_key.list_signer.id
}

# Log every sign / public-key read against KMS.
resource "google_project_iam_audit_config" "kms" {
  project = var.project_id
  service = "cloudkms.googleapis.com"
  audit_log_config {
    log_type = "DATA_READ"
  }
  audit_log_config {
    log_type = "DATA_WRITE"
  }
}

# --- Service accounts --------------------------------------------------------

resource "google_service_account" "signer" {
  account_id   = "trust-list-signer"
  display_name = "Trust list signer (KMS sign only)"
  depends_on   = [google_project_service.enabled]
}

resource "google_service_account" "publisher" {
  account_id   = "trust-list-publisher"
  display_name = "Trust list publisher (bucket write only)"
  depends_on   = [google_project_service.enabled]
}

resource "google_kms_crypto_key_iam_member" "signer" {
  crypto_key_id = google_kms_crypto_key.list_signer.id
  role          = "roles/cloudkms.signerVerifier"
  member        = google_service_account.signer.member
}

resource "google_storage_bucket_iam_member" "publisher" {
  bucket = google_storage_bucket.lists.name
  role   = "roles/storage.objectAdmin"
  member = google_service_account.publisher.member
}

# --- GitHub Actions -> GCP (Workload Identity Federation, no stored keys) -----

resource "google_iam_workload_identity_pool" "github" {
  workload_identity_pool_id = "github"
  display_name              = "GitHub Actions"
  depends_on                = [google_project_service.enabled]
}

resource "google_iam_workload_identity_pool_provider" "github" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = "c2pa-trust-list"
  display_name                       = "c2pa-trust-list-dev"

  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }

  attribute_mapping = {
    "google.subject"           = "assertion.sub"
    "attribute.repository"     = "assertion.repository"
    "attribute.repository_id"  = "assertion.repository_id"
    "attribute.ref"            = "assertion.ref"
    "attribute.environment"    = "assertion.environment"
  }

  # Only main of this exact repo, running in the protected environment, can get a token.
  attribute_condition = join(" && ", [
    "assertion.repository_id == '${var.github_repository_id}'",
    "assertion.ref == 'refs/heads/main'",
    "assertion.environment == '${var.github_environment}'",
  ])
}

locals {
  github_principal = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.repository_id/${var.github_repository_id}"
}

resource "google_service_account_iam_member" "signer_wif" {
  service_account_id = google_service_account.signer.name
  role               = "roles/iam.workloadIdentityUser"
  member             = local.github_principal
}

resource "google_service_account_iam_member" "publisher_wif" {
  service_account_id = google_service_account.publisher.name
  role               = "roles/iam.workloadIdentityUser"
  member             = local.github_principal
}

# --- Public bucket -----------------------------------------------------------

resource "google_storage_bucket" "lists" {
  name                        = var.bucket_name
  location                    = upper(var.location)
  uniform_bucket_level_access = true
  public_access_prevention    = "inherited"

  versioning {
    enabled = true
  }

  # Lists are fetched cross-origin (e.g. the C2PA Conformance Explorer).
  cors {
    origin          = ["*"]
    method          = ["GET", "HEAD"]
    response_header = ["Content-Type", "ETag", "Last-Modified"]
    max_age_seconds = 3600
  }

  # Keep old object versions for a year so any published list can be recovered.
  lifecycle_rule {
    condition {
      days_since_noncurrent_time = 365
    }
    action {
      type = "Delete"
    }
  }

  depends_on = [google_project_service.enabled, google_org_policy_policy.public_access_prevention]
}

resource "google_storage_bucket_iam_member" "public_read" {
  bucket     = google_storage_bucket.lists.name
  role       = "roles/storage.objectViewer"
  member     = "allUsers"
  depends_on = [google_org_policy_policy.allowed_member_domains]
}

# --- Optional project-level org policy overrides ----------------------------

resource "google_org_policy_policy" "public_access_prevention" {
  count  = var.manage_org_policy_overrides ? 1 : 0
  name   = "projects/${var.project_id}/policies/storage.publicAccessPrevention"
  parent = "projects/${var.project_id}"
  spec {
    rules {
      enforce = "FALSE"
    }
  }
  depends_on = [google_project_service.enabled]
}

resource "google_org_policy_policy" "allowed_member_domains" {
  count  = var.manage_org_policy_overrides ? 1 : 0
  name   = "projects/${var.project_id}/policies/iam.allowedPolicyMemberDomains"
  parent = "projects/${var.project_id}"
  spec {
    rules {
      allow_all = "TRUE"
    }
  }
  depends_on = [google_project_service.enabled]
}
