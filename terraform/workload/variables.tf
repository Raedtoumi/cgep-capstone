variable "aws_region" {
  description = "AWS region"
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Deployment environment"
  type        = string
  default     = "production"
  validation {
    condition     = contains(["production", "staging", "dev"], var.environment)
    error_message = "environment must be production, staging, or dev."
  }
}

variable "bucket_name" {
  description = "Name for the workload S3 bucket"
  type        = string
  validation {
    condition     = length(var.bucket_name) >= 3 && length(var.bucket_name) <= 63
    error_message = "bucket_name must be between 3 and 63 characters."
  }
}

variable "kms_key_arn" {
  description = "ARN of the KMS CMK for S3 encryption (output from terraform/baseline)"
  type        = string
  validation {
    condition     = startswith(var.kms_key_arn, "arn:aws:kms:")
    error_message = "kms_key_arn must be a valid KMS key ARN."
  }
}

variable "vpc_id" {
  description = "VPC ID for security group placement"
  type        = string
}

variable "allowed_cidr_blocks" {
  description = "CIDR blocks allowed inbound — must not include 0.0.0.0/0 (CC6.6)"
  type        = list(string)
  default     = ["10.0.0.0/8"]
  validation {
    condition     = !contains(var.allowed_cidr_blocks, "0.0.0.0/0")
    error_message = "allowed_cidr_blocks must not contain 0.0.0.0/0 (violates CC6.6)."
  }
}

variable "data_classification" {
  description = "Data classification label (public, internal, confidential, restricted)"
  type        = string
  default     = "confidential"
  validation {
    condition     = contains(["public", "internal", "confidential", "restricted"], var.data_classification)
    error_message = "data_classification must be public, internal, confidential, or restricted."
  }
}
