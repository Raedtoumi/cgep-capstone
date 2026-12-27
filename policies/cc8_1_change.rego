# METADATA
# title: CC8.1 Change Management Controls
# description: >
#   S3 buckets must have versioning enabled. Versioning provides a complete
#   history of object changes, enabling recovery from accidental overwrites
#   or deletes — a core CC8.1 change management requirement.
# custom:
#   control_id: CC8.1
#   severity: MEDIUM
#   framework: SOC 2 TSC 2017
#   category: Security — Change Management
#   remediation: >
#     Add aws_s3_bucket_versioning with versioning_configuration.status = "Enabled".
#     Suspended versioning does not satisfy CC8.1.
package soc2.cc8_1

import rego.v1

# METADATA
# title: Deny S3 bucket without versioning configuration
deny contains msg if {
	some bucket in input.planned_values.root_module.resources
	bucket.type == "aws_s3_bucket"
	not has_versioning(bucket.values.bucket)
	msg := sprintf(
		"[CC8.1] %s: S3 bucket has no versioning configuration — object history is not preserved",
		[bucket.address],
	)
}

# METADATA
# title: Deny suspended versioning
deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "aws_s3_bucket_versioning"
	some config in r.values.versioning_configuration
	config.status != "Enabled"
	msg := sprintf(
		"[CC8.1] %s: versioning is %q — must be Enabled to satisfy change management requirements",
		[r.address, config.status],
	)
}

has_versioning(bucket_name) if {
	some r in input.planned_values.root_module.resources
	r.type == "aws_s3_bucket_versioning"
	r.values.bucket == bucket_name
	some config in r.values.versioning_configuration
	config.status == "Enabled"
}
