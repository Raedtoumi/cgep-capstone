package soc2.cc7_2_test

import rego.v1

bad_input := {"planned_values": {"root_module": {"resources": [
	{
		"address": "aws_cloudtrail.disabled",
		"type": "aws_cloudtrail",
		"values": {
			"name": "disabled-trail",
			"enable_log_file_validation": false,
			"is_multi_region_trail": false,
			"include_global_service_events": false,
		},
	},
]}}}

good_input := {"planned_values": {"root_module": {"resources": [
	{
		"address": "aws_cloudtrail.compliant",
		"type": "aws_cloudtrail",
		"values": {
			"name": "compliant-trail",
			"enable_log_file_validation": true,
			"is_multi_region_trail": true,
			"include_global_service_events": true,
		},
	},
]}}}

test_deny_no_log_validation if {
	violations := data.soc2.cc7_2.deny with input as bad_input
	some v in violations
	contains(v, "enable_log_file_validation")
}

test_deny_single_region if {
	violations := data.soc2.cc7_2.deny with input as bad_input
	some v in violations
	contains(v, "is_multi_region_trail")
}

test_allow_compliant_trail if {
	violations := data.soc2.cc7_2.deny with input as good_input
	count(violations) == 0
}
