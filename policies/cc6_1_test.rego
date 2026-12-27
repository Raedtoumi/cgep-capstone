package soc2.cc6_1_test

import rego.v1

# ── Failing fixtures ─────────────────────────────────────────────────────────

bad_input := {"planned_values": {"root_module": {"resources": [
	{
		"address": "aws_s3_bucket_public_access_block.bad",
		"type": "aws_s3_bucket_public_access_block",
		"values": {
			"bucket": "bad-bucket",
			"block_public_acls": false,
			"block_public_policy": false,
			"ignore_public_acls": false,
			"restrict_public_buckets": false,
		},
	},
]}}}

good_input := {"planned_values": {"root_module": {"resources": [
	{
		"address": "aws_s3_bucket_public_access_block.good",
		"type": "aws_s3_bucket_public_access_block",
		"values": {
			"bucket": "good-bucket",
			"block_public_acls": true,
			"block_public_policy": true,
			"ignore_public_acls": true,
			"restrict_public_buckets": true,
		},
	},
]}}}

# ── Tests ────────────────────────────────────────────────────────────────────

test_deny_public_acls if {
	violations := data.soc2.cc6_1.deny with input as bad_input
	count(violations) == 4
}

test_deny_messages_contain_cc6_1 if {
	violations := data.soc2.cc6_1.deny with input as bad_input
	some v in violations
	contains(v, "[CC6.1]")
}

test_allow_compliant_access_block if {
	violations := data.soc2.cc6_1.deny with input as good_input
	count(violations) == 0
}
