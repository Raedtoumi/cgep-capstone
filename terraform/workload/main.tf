terraform {
  required_version = ">= 1.9.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
  default_tags {
    tags = {
      managed_by          = "terraform"
      project             = "cgep-capstone"
      compliance_scope    = "soc2-tsc"
      environment         = var.environment
      data_classification = var.data_classification
    }
  }
}

# ── S3 Workload Bucket (gap-closed compliant) ────────────────────────────────
resource "aws_s3_bucket" "workload" {
  bucket = var.bucket_name
}

# CC6.7 — Encryption with customer CMK
resource "aws_s3_bucket_server_side_encryption_configuration" "workload" {
  bucket = aws_s3_bucket.workload.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = var.kms_key_arn
    }
    bucket_key_enabled = true
  }
}

# CC6.1 — Block all public access
resource "aws_s3_bucket_public_access_block" "workload" {
  bucket = aws_s3_bucket.workload.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# CC8.1 — Versioning enabled for change management
resource "aws_s3_bucket_versioning" "workload" {
  bucket = aws_s3_bucket.workload.id
  versioning_configuration {
    status = "Enabled"
  }
}

# CC6.1 — Bucket policy enforces HTTPS-only and denies unencrypted uploads
resource "aws_s3_bucket_policy" "workload" {
  bucket     = aws_s3_bucket.workload.id
  depends_on = [aws_s3_bucket_public_access_block.workload]

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyHTTP"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = ["${aws_s3_bucket.workload.arn}", "${aws_s3_bucket.workload.arn}/*"]
        Condition = {
          Bool = { "aws:SecureTransport" = "false" }
        }
      },
      {
        Sid       = "DenyUnencryptedUploads"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.workload.arn}/*"
        Condition = {
          StringNotEquals = { "s3:x-amz-server-side-encryption" = "aws:kms" }
        }
      }
    ]
  })
}

# CC6.6 — Security group restricts inbound access (no 0.0.0.0/0)
resource "aws_security_group" "workload" {
  name        = "${var.bucket_name}-sg"
  description = "Workload security group — CC6.6 compliant"
  vpc_id      = var.vpc_id

  ingress {
    description = "HTTPS from internal network only"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = var.allowed_cidr_blocks
  }

  egress {
    description = "Allow all outbound"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

data "aws_caller_identity" "current" {}
