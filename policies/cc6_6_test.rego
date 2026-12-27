package soc2.cc6_6_test

import rego.v1

bad_input := {"planned_values": {"root_module": {"resources": [
	{
		"address": "aws_security_group.open",
		"type": "aws_security_group",
		"values": {
			"name": "open-sg",
			"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"], "ipv6_cidr_blocks": []}],
			"egress": [],
		},
	},
]}}}

good_input := {"planned_values": {"root_module": {"resources": [
	{
		"address": "aws_security_group.restricted",
		"type": "aws_security_group",
		"values": {
			"name": "restricted-sg",
			"ingress": [{"from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": ["10.0.0.0/8"], "ipv6_cidr_blocks": []}],
			"egress": [],
		},
	},
]}}}

test_deny_open_ssh if {
	violations := data.soc2.cc6_6.deny with input as bad_input
	count(violations) == 1
}

test_deny_message_contains_cc6_6 if {
	violations := data.soc2.cc6_6.deny with input as bad_input
	some v in violations
	contains(v, "[CC6.6]")
}

test_allow_restricted_sg if {
	violations := data.soc2.cc6_6.deny with input as good_input
	count(violations) == 0
}
