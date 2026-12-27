# METADATA
# title: CC6.1 Logical Access Controls
# description: >
#   S3 buckets must block all public access. All four public access block
#   settings must be true to prevent unauthorized data exposure.
# custom:
#   control_id: CC6.1
#   severity: CRITICAL
#   framework: SOC 2 TSC 2017
#   category: Security — Logical and Physical Access Controls
#   remediation: >
#     Add aws_s3_bucket_public_access_block with block_public_acls=true,
#     block_public_policy=true, ignore_public_acls=true,
#     restrict_public_buckets=true
package soc2.cc6_1

import rego.v1

# METADATA
# title: Deny public ACLs
deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "aws_s3_bucket_public_access_block"
	r.values.block_public_acls == false
	msg := sprintf("[CC6.1] %s: block_public_acls must be true — public ACLs allow unauthorized access", [r.address])
}

# METADATA
# title: Deny public bucket policies
deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "aws_s3_bucket_public_access_block"
	r.values.block_public_policy == false
	msg := sprintf("[CC6.1] %s: block_public_policy must be true — public policies expose bucket contents", [r.address])
}

# METADATA
# title: Deny ignore public ACLs disabled
deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "aws_s3_bucket_public_access_block"
	r.values.ignore_public_acls == false
	msg := sprintf("[CC6.1] %s: ignore_public_acls must be true — existing public ACLs must be ignored", [r.address])
}

# METADATA
# title: Deny unrestricted public buckets
deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "aws_s3_bucket_public_access_block"
	r.values.restrict_public_buckets == false
	msg := sprintf("[CC6.1] %s: restrict_public_buckets must be true — bucket must not be publicly accessible", [r.address])
}
