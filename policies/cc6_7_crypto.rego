# METADATA
# title: CC6.7 Encryption Controls
# description: >
#   S3 buckets must use KMS customer-managed keys (CMK) for server-side
#   encryption. Default SSE-S3 (AES256) is not acceptable — a CMK is required
#   to maintain key management control under CC6.7.
# custom:
#   control_id: CC6.7
#   severity: HIGH
#   framework: SOC 2 TSC 2017
#   category: Security — Logical and Physical Access Controls
#   remediation: >
#     Add aws_s3_bucket_server_side_encryption_configuration with
#     sse_algorithm = "aws:kms" and a non-null kms_master_key_id pointing
#     to a customer-managed KMS key.
package soc2.cc6_7

import rego.v1

# METADATA
# title: Deny S3 bucket without KMS encryption configuration
deny contains msg if {
	some bucket in input.planned_values.root_module.resources
	bucket.type == "aws_s3_bucket"
	not has_kms_encryption(bucket.values.bucket)
	msg := sprintf(
		"[CC6.7] %s: S3 bucket has no KMS encryption configuration — data at rest must use a customer CMK",
		[bucket.address],
	)
}

# METADATA
# title: Deny non-KMS encryption algorithm
deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "aws_s3_bucket_server_side_encryption_configuration"
	some rule in r.values.rule
	some apply in rule.apply_server_side_encryption_by_default
	apply.sse_algorithm != "aws:kms"
	msg := sprintf(
		"[CC6.7] %s: sse_algorithm is %q — must be aws:kms for CMK-based encryption",
		[r.address, apply.sse_algorithm],
	)
}

# METADATA
# title: Deny KMS encryption without customer CMK
deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "aws_s3_bucket_server_side_encryption_configuration"
	some rule in r.values.rule
	some apply in rule.apply_server_side_encryption_by_default
	apply.sse_algorithm == "aws:kms"
	not apply.kms_master_key_id
	msg := sprintf(
		"[CC6.7] %s: kms_master_key_id is null — must specify a customer-managed KMS key ARN",
		[r.address],
	)
}

has_kms_encryption(bucket_name) if {
	some r in input.planned_values.root_module.resources
	r.type == "aws_s3_bucket_server_side_encryption_configuration"
	r.values.bucket == bucket_name
	some rule in r.values.rule
	some apply in rule.apply_server_side_encryption_by_default
	apply.sse_algorithm == "aws:kms"
	apply.kms_master_key_id
}
