# METADATA
# title: CC7.2 System Monitoring
# description: >
#   CloudTrail must be multi-region and have log file validation enabled.
#   These settings ensure tamper-evident, comprehensive audit logs across
#   all AWS regions as required by CC7.2 continuous monitoring.
# custom:
#   control_id: CC7.2
#   severity: HIGH
#   framework: SOC 2 TSC 2017
#   category: Security — System Operations
#   remediation: >
#     Set enable_log_file_validation = true and is_multi_region_trail = true
#     on all aws_cloudtrail resources.
package soc2.cc7_2

import rego.v1

# METADATA
# title: Deny CloudTrail without log file validation
deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "aws_cloudtrail"
	r.values.enable_log_file_validation == false
	msg := sprintf(
		"[CC7.2] %s: enable_log_file_validation must be true — log integrity cannot be verified without it",
		[r.address],
	)
}

# METADATA
# title: Deny CloudTrail not covering all regions
deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "aws_cloudtrail"
	r.values.is_multi_region_trail == false
	msg := sprintf(
		"[CC7.2] %s: is_multi_region_trail must be true — single-region trails miss activity in other regions",
		[r.address],
	)
}

# METADATA
# title: Deny CloudTrail not capturing global service events
deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "aws_cloudtrail"
	r.values.include_global_service_events == false
	msg := sprintf(
		"[CC7.2] %s: include_global_service_events must be true — IAM and STS events must be captured",
		[r.address],
	)
}
