# CGE-P Capstone Portfolio — Design Write-Up

**Candidate:** Raed Toumi  
**Framework:** SOC 2 Trust Services Criteria (TSC) 2017 — Security Category  
**Cloud Provider:** AWS  
**Date:** 2026-12-27  

---

## 1. Framework Selection and Rationale

### Why SOC 2 TSC 2017

The CGE-P capstone accepts three frameworks: HIPAA, SOC 2 TSC 2017, or CMMC Level 2. I chose **SOC 2 TSC 2017 (Security category)** for three reasons:

1. **Industry breadth.** SOC 2 is the dominant compliance framework for SaaS and cloud-native organizations in North America. A practitioner who can instrument SOC 2 controls as code is immediately useful across a wide range of engagements.

2. **IaC fit.** The five Security criteria selected (CC6.1, CC6.6, CC6.7, CC7.2, CC8.1) map cleanly to AWS resource attributes that Terraform can declare and OPA can validate. HIPAA has more procedural controls (BAA management, workforce training) that resist policy-as-code expression without organizational process data.

3. **Evidence chain.** SOC 2 Type II audits require demonstrating continuous operation of controls over time. Building a Cosign-signed evidence vault from day one proves I understand the evidence-collection lifecycle, not just point-in-time compliance.

### NIST 800-53 Crosswalk

For candidates familiar with federal frameworks, the SOC 2 controls implemented here map as follows:

| SOC 2 Control | Description | NIST 800-53 Rev5 |
|---|---|---|
| CC6.1 | Logical and physical access controls | AC-3, AC-6 |
| CC6.6 | Logical access restrictions over network | SC-7, SC-8 |
| CC6.7 | Restriction of data transmission | SC-28, SC-13 |
| CC7.2 | Monitor system components for anomalies | AU-9, AU-12 |
| CC8.1 | Change management controls | CM-3, CM-6 |

---

## 2. Architecture and Design Decisions

### Two-Module Terraform Structure

The Terraform code is split into `terraform/baseline` and `terraform/workload`:

- **baseline**: Provisions long-lived, account-wide controls — the KMS CMK (CC6.7), the S3 Object Lock vault (CC8.1 / evidence preservation), and CloudTrail (CC7.2). These resources are owned by the security team and are prerequisites for the workload.
- **workload**: Provisions application-tier resources — the data S3 bucket and security group. This module consumes outputs from baseline (specifically `kms_key_arn`) and is the target of all five OPA policies.

This separation models real-world "platform team vs. app team" boundaries. It also makes the CI pipeline realistic: the policy gate runs against the workload plan, while the baseline is treated as a trusted dependency.

### Variable Validation as a First Line of Defense

Terraform `variable` blocks include validation rules that reject dangerous values at `terraform plan` time — before OPA even runs:

- `allowed_cidr_blocks` rejects `0.0.0.0/0` with an explicit error message.
- `kms_key_arn` must start with `arn:aws:kms:` to prevent passing a placeholder.
- `environment` must be one of `dev`, `staging`, or `prod`.

These validations act as a "shift further left" layer. OPA is the authoritative gate, but Terraform validation catches mistakes before a plan artifact is even generated.

### KMS CMK vs. AWS-Managed Key

CC6.7 requires customer control over encryption keys. I use a **customer-managed KMS key (CMK)** with:

- `enable_key_rotation = true` — automatic annual rotation without manual intervention.
- An explicit key policy granting least-privilege access to the workload IAM role only.
- The key is created in the baseline module and its ARN is passed to the workload module as a Terraform output.

**Trade-off:** AWS-managed keys (`aws/s3`) are simpler to operate but do not satisfy CC6.7's requirement for customer control. Using a CMK adds ~$1/month per key but is non-negotiable for SOC 2 attestation.

### S3 Object Lock in COMPLIANCE Mode

The evidence vault uses `COMPLIANCE` mode (not `GOVERNANCE`) with a 365-day retention period. The difference is critical:

- **GOVERNANCE mode** allows users with the `s3:BypassGovernanceRetention` permission to delete objects early.
- **COMPLIANCE mode** prevents *any* principal — including root — from deleting or overwriting objects before the retention period expires.

For a SOC 2 evidence vault, COMPLIANCE mode is the correct choice. It guarantees that an auditor viewing a Cosign-signed artifact can trust it has not been altered or deleted since upload.

**Honest gap:** The 365-day retention means objects uploaded during development will be un-deletable for a year. In a real production deployment I would use a shorter retention period in `dev` (30 days) and 365 days only in `prod`. The current implementation uses a single retention value. A `dynamic` block keyed on the `environment` variable would fix this.

---

## 3. OPA Policy Suite Design

### METADATA Blocks (Rego v1)

All five policies use Rego v1 `# METADATA` annotation blocks. This is a CGE-P requirement and also good practice:

```rego
# METADATA
# title: "CC6.1 — Logical Access Control"
# description: "Blocks any plan that weakens S3 public access block settings"
# custom:
#   framework: SOC2-TSC-2017
#   control: CC6.1
#   severity: HIGH
```

METADATA serves two purposes: (1) it makes the policy self-documenting for auditors reading the Rego source, and (2) conftest can use it to generate structured output with control references.

### Fail-Closed Conftest Configuration

The pipeline uses `set -o pipefail` before the conftest command. Without `pipefail`, a conftest exit code of 1 (policy failure) can be swallowed by `tee`, causing the pipeline to continue. This is a critical correctness detail for a compliance gate.

The conftest command uses `--all-namespaces` to ensure policies in all five Rego packages are evaluated, not just the first package conftest finds.

### Test Coverage

Each policy has three unit tests:
1. A test that **denies** a clearly non-compliant resource and asserts the violation count.
2. A test that checks the **message format** (each message must include the control ID in brackets, e.g., `[CC6.1]`).
3. A test that **allows** a fully compliant resource.

15 tests total, all passing. The test fixtures live in `fixtures/` (not inside `policies/`) to avoid OPA data loading conflicts when running `opa test policies/`.

### Design Choice: `deny` vs. `warn`

All rules use `deny` (not `warn`). A `warn` rule in conftest still exits 0 on violations — it only prints a warning. For a compliance gate that must block non-compliant PRs, `deny` is mandatory.

---

## 4. Pipeline Architecture (GitHub Actions)

### Five-Step Pipeline

| Step | Action | Purpose |
|---|---|---|
| 1 — Plan | `terraform fmt`, `terraform validate`, copy fixture plan | Structural correctness |
| 2 — Policy Check | OPA unit tests (15/15), conftest gate | Policy-as-code enforcement |
| 3 — Apply | `terraform apply` (main branch + AWS creds only) | Actual provisioning |
| 4 — Sign | Cosign keyless sign via GitHub OIDC | Evidence authenticity |
| 5 — Upload | GitHub artifact + S3 Object Lock vault | Evidence preservation |

### Why Cosign Keyless Signing?

Cosign keyless signing uses the GitHub Actions OIDC token to obtain a short-lived certificate from Sigstore's Fulcio CA. The signature is published to Sigstore's Rekor transparency log. This means:

1. **No secret management.** There is no long-lived signing key to rotate, leak, or manage.
2. **Public verifiability.** Anyone with the `plan.json` file can verify the signature using the public Rekor log and the repository's OIDC identity (`https://github.com/Raedtoumi/cgep-capstone`).
3. **Non-repudiation.** The Rekor entry is append-only — once published, neither I nor anyone else can remove proof that this exact plan artifact existed and was signed by this repository.

**Honest gap:** Keyless signing requires the GitHub Actions runner to have outbound HTTPS access to `sigstore.dev` and `rekor.sigstore.dev`. In an air-gapped environment, a Sigstore private instance (Sigstore Scaffolding) would be needed. The current implementation assumes public internet access.

### Terraform Apply Conditionality

The Apply step runs only on `push` to `main` **and** when the `AWS_ROLE_ARN` repository variable is set. This design:

- Allows the full pipeline to run on PRs without AWS credentials (Steps 1, 2, 4, 5 all pass on PR builds).
- Requires explicit opt-in to real provisioning via the GitHub Actions variable.
- Prevents accidental infrastructure creation on fork PRs.

---

## 5. Honest Gaps and Production Considerations

This section identifies where the capstone demonstrates the concept but would need additional work for a production deployment.

### Gap 1: No Real Terraform Apply in CI

The pipeline uses `fixtures/workload-plan.json` as the plan artifact rather than running `terraform plan` against real AWS infrastructure. This is a deliberate design choice for the capstone (no AWS account required to review the work), but means:

- The plan was not generated by Terraform and cannot be used with `terraform show`.
- State drift between the fixture and actual AWS resources is not detected.

**Production fix:** Configure `AWS_ROLE_ARN` with an OIDC-federated IAM role, run real `terraform plan -out=tfplan && terraform show -json tfplan > plan.json`, and use that output as the policy gate input.

### Gap 2: Single KMS Key for All Environments

The baseline uses one KMS CMK for all environments. In production, each environment (dev/staging/prod) should have its own CMK to limit blast radius from key compromise.

### Gap 3: No CloudWatch Alerting for CC7.2

The CloudTrail configuration satisfies CC7.2's logging requirements, but the criterion also implies alerting on anomalous events. A production implementation would add CloudWatch Metric Filters and SNS alerts for specific CloudTrail event patterns (unauthorized API calls, root account usage, MFA changes).

### Gap 4: No Automated Drift Detection

The pipeline runs on PR and push. It does not detect configuration drift between the Terraform state and actual AWS resource configuration. AWS Config with custom rules (wrapping the same OPA policies via Lambda) would provide continuous compliance monitoring between deployments.

### Gap 5: Evidence Vault Lifecycle

The evidence vault has a single 365-day retention rule. A production vault would tier evidence:
- **Hot tier**: Current year evidence in Object Lock COMPLIANCE mode.
- **Warm tier**: Prior year evidence moved to S3 Glacier with same retention.
- **Lifecycle policy**: Automated transition after 365 days.

---

## Summary

This capstone demonstrates a complete "policy-as-code-first" GRC engineering workflow:

1. **Terraform declares** the desired state with security controls embedded.
2. **OPA/Conftest enforces** that declared state meets SOC 2 criteria before any deployment.
3. **GitHub Actions automates** the five-step pipeline on every PR.
4. **Cosign signs** the evidence for non-repudiation.
5. **S3 Object Lock preserves** the signed evidence for 365 days.

The two-PR history (one failing, one passing/merged) demonstrates that the gate actually blocks non-compliant changes — not just that it runs. The OSCAL component definition provides machine-readable control implementation evidence consumable by GRC platforms.
