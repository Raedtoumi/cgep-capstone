# METADATA
# title: CC6.6 Network Boundary Protection
# description: >
#   Security groups must not allow unrestricted inbound access from 0.0.0.0/0
#   or ::/0 on any port. Network boundaries must restrict access to known
#   authorized sources.
# custom:
#   control_id: CC6.6
#   severity: CRITICAL
#   framework: SOC 2 TSC 2017
#   category: Security — Logical and Physical Access Controls
#   remediation: >
#     Replace cidr_blocks = ["0.0.0.0/0"] with specific trusted CIDR ranges.
#     Use security group references instead of CIDR where possible.
package soc2.cc6_6

import rego.v1

# METADATA
# title: Deny unrestricted IPv4 inbound
deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "aws_security_group"
	some rule in r.values.ingress
	"0.0.0.0/0" in rule.cidr_blocks
	msg := sprintf(
		"[CC6.6] %s: ingress rule allows 0.0.0.0/0 on port %d — network boundary is unrestricted",
		[r.address, rule.from_port],
	)
}

# METADATA
# title: Deny unrestricted IPv6 inbound
deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "aws_security_group"
	some rule in r.values.ingress
	"::/0" in rule.ipv6_cidr_blocks
	msg := sprintf(
		"[CC6.6] %s: ingress rule allows ::/0 on port %d — IPv6 network boundary is unrestricted",
		[r.address, rule.from_port],
	)
}
