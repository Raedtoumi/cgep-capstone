package soc2.cc6_7_test

import rego.v1

bad_input := {"planned_values": {"root_module": {"resources": [
	{
		"address": "aws_s3_bucket.unencrypted",
		"type": "aws_s3_bucket",
		"values": {"bucket": "unencrypted-bucket"},
	},
]}}}

aes_input := {"planned_values": {"root_module": {"resources": [
	{
		"address": "aws_s3_bucket.aes_only",
		"type": "aws_s3_bucket",
		"values": {"bucket": "aes-bucket"},
	},
	{
		"address": "aws_s3_bucket_server_side_encryption_configuration.aes",
		"type": "aws_s3_bucket_server_side_encryption_configuration",
		"values": {
			"bucket": "aes-bucket",
			"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "AES256", "kms_master_key_id": null}], "bucket_key_enabled": false}],
		},
	},
]}}}

good_input := {"planned_values": {"root_module": {"resources": [
	{
		"address": "aws_s3_bucket.encrypted",
		"type": "aws_s3_bucket",
		"values": {"bucket": "encrypted-bucket"},
	},
	{
		"address": "aws_s3_bucket_server_side_encryption_configuration.kms",
		"type": "aws_s3_bucket_server_side_encryption_configuration",
		"values": {
			"bucket": "encrypted-bucket",
			"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms", "kms_master_key_id": "arn:aws:kms:us-east-1:123456789012:key/abc123"}], "bucket_key_enabled": true}],
		},
	},
]}}}

test_deny_no_encryption if {
	violations := data.soc2.cc6_7.deny with input as bad_input
	count(violations) >= 1
}

test_deny_aes256_not_kms if {
	violations := data.soc2.cc6_7.deny with input as aes_input
	count(violations) >= 1
}

test_allow_kms_cmk if {
	violations := data.soc2.cc6_7.deny with input as good_input
	count(violations) == 0
}
