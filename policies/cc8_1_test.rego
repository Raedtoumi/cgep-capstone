package soc2.cc8_1_test

import rego.v1

bad_input := {"planned_values": {"root_module": {"resources": [
	{
		"address": "aws_s3_bucket.no_versioning",
		"type": "aws_s3_bucket",
		"values": {"bucket": "no-version-bucket"},
	},
]}}}

suspended_input := {"planned_values": {"root_module": {"resources": [
	{
		"address": "aws_s3_bucket.suspended",
		"type": "aws_s3_bucket",
		"values": {"bucket": "suspended-bucket"},
	},
	{
		"address": "aws_s3_bucket_versioning.suspended",
		"type": "aws_s3_bucket_versioning",
		"values": {
			"bucket": "suspended-bucket",
			"versioning_configuration": [{"status": "Suspended"}],
		},
	},
]}}}

good_input := {"planned_values": {"root_module": {"resources": [
	{
		"address": "aws_s3_bucket.versioned",
		"type": "aws_s3_bucket",
		"values": {"bucket": "versioned-bucket"},
	},
	{
		"address": "aws_s3_bucket_versioning.enabled",
		"type": "aws_s3_bucket_versioning",
		"values": {
			"bucket": "versioned-bucket",
			"versioning_configuration": [{"status": "Enabled"}],
		},
	},
]}}}

test_deny_no_versioning if {
	violations := data.soc2.cc8_1.deny with input as bad_input
	count(violations) >= 1
}

test_deny_suspended_versioning if {
	violations := data.soc2.cc8_1.deny with input as suspended_input
	count(violations) >= 1
}

test_allow_enabled_versioning if {
	violations := data.soc2.cc8_1.deny with input as good_input
	count(violations) == 0
}
