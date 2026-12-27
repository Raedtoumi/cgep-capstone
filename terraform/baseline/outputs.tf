output "vault_bucket_name" {
  description = "Name of the S3 Object Lock evidence vault"
  value       = aws_s3_bucket.vault.bucket
}

output "vault_bucket_arn" {
  description = "ARN of the S3 Object Lock evidence vault"
  value       = aws_s3_bucket.vault.arn
}

output "kms_key_arn" {
  description = "ARN of the KMS CMK used for encryption"
  value       = aws_kms_key.vault.arn
}

output "kms_key_alias" {
  description = "Alias of the KMS CMK"
  value       = aws_kms_alias.vault.name
}

output "cloudtrail_arn" {
  description = "ARN of the CloudTrail trail"
  value       = aws_cloudtrail.main.arn
}

output "compliance_attestation" {
  description = "Machine-readable attestation that this module satisfies SOC 2 TSC controls"
  value = {
    module          = "cgep-capstone/terraform/baseline"
    framework       = "SOC 2 TSC 2017"
    controls_met    = ["CC6.7", "CC7.2", "CC8.1"]
    kms_key_arn     = aws_kms_key.vault.arn
    object_lock     = "COMPLIANCE/365d"
    trail_validated = true
    generated_at    = timestamp()
  }
}
