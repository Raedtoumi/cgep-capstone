variable "aws_region" {
  description = "AWS region for all resources"
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Deployment environment (production, staging, dev)"
  type        = string
  default     = "production"

  validation {
    condition     = contains(["production", "staging", "dev"], var.environment)
    error_message = "environment must be production, staging, or dev."
  }
}

variable "vault_bucket_prefix" {
  description = "Prefix for the S3 evidence vault bucket name"
  type        = string
  default     = "cgep-capstone-vault"

  validation {
    condition     = length(var.vault_bucket_prefix) >= 3 && length(var.vault_bucket_prefix) <= 37
    error_message = "vault_bucket_prefix must be between 3 and 37 characters."
  }
}
