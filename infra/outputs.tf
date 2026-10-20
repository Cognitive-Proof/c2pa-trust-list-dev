# Non-secret values; set them as GitHub Actions variables (see README).

output "workload_identity_provider" {
  value = google_iam_workload_identity_pool_provider.github.name
}

output "signer_service_account" {
  value = google_service_account.signer.email
}

output "publisher_service_account" {
  value = google_service_account.publisher.email
}

output "kms_key_version" {
  description = "Full resource name of the primary key version used for signing."
  value       = trimprefix(data.google_kms_crypto_key_version.list_signer.id, "//cloudkms.googleapis.com/v1/")
}

output "bucket" {
  value = google_storage_bucket.lists.name
}

output "public_base_url" {
  value = "https://storage.googleapis.com/${google_storage_bucket.lists.name}"
}
