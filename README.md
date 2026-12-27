# CGE-P Capstone — SOC 2 TSC Compliance Portfolio

**Framework:** SOC 2 Trust Services Criteria (TSC) 2017 — Security Category  
**Cloud:** AWS  
**Pipeline:** GitHub Actions (5-step: Plan → Policy → Apply → Sign → Vault)

This repository is the CGE-P (Certified GRC Engineer Practitioner) capstone portfolio. It demonstrates policy-as-code enforcement of five SOC 2 Security controls using Terraform, OPA/Conftest, Cosign, and an S3 Object Lock evidence vault.

---

## Controls Implemented

| Control | Description | Terraform Resource | OPA Policy |
|---|---|---|---|
| CC6.1 | Logical access control | `aws_s3_bucket_public_access_block` | `policies/cc6_1_access.rego` |
| CC6.6 | Network boundary protection | `aws_security_group` | `policies/cc6_6_network.rego` |
| CC6.7 | Encryption at rest (KMS CMK) | `aws_s3_bucket_server_side_encryption_configuration` | `policies/cc6_7_crypto.rego` |
| CC7.2 | Monitoring (CloudTrail) | `aws_cloudtrail` | `policies/cc7_2_monitoring.rego` |
| CC8.1 | Change management (versioning) | `aws_s3_bucket_versioning` | `policies/cc8_1_change.rego` |

## Repository Structure

```
cgep-capstone/
├── terraform/
│   ├── baseline/          # KMS CMK + S3 Object Lock vault + CloudTrail
│   └── workload/          # Application S3 bucket + Security Group
├── policies/
│   ├── cc6_1_access.rego  # CC6.1 policy + tests
│   ├── cc6_6_network.rego # CC6.6 policy + tests
│   ├── cc6_7_crypto.rego  # CC6.7 policy + tests
│   ├── cc7_2_monitoring.rego # CC7.2 policy + tests
│   └── cc8_1_change.rego  # CC8.1 policy + tests
├── fixtures/
│   ├── bad-plan.json      # Non-compliant plan (fails all 5 policies)
│   ├── good-plan.json     # Compliant plan (passes all 5 policies)
│   └── workload-plan.json # Plan used in CI pipeline
├── oscal/
│   └── component-definition.json  # OSCAL 1.1.2 control implementations
├── scripts/
│   └── verify-evidence.sh # Evidence chain-of-custody verification
├── evidence/              # Pipeline-generated evidence (gitignored)
├── .github/workflows/
│   └── compliance-gate.yml # 5-step CI/CD pipeline
└── WRITEUP.md             # Design decisions and trade-offs
```

## Running Locally

### Prerequisites

- [OPA v1.1+](https://www.openpolicyagent.org/docs/latest/#running-opa)
- [Conftest v0.57+](https://www.conftest.dev/install/)
- [Terraform v1.9+](https://www.terraform.io/downloads)

### Run OPA Unit Tests

```bash
opa test policies/ -v
# Expected: 15/15 PASS
```

### Run Conftest Policy Gate

```bash
# Test the compliant plan (should pass):
conftest test fixtures/good-plan.json --policy policies/ --all-namespaces --output json

# Test the non-compliant plan (should fail with violations):
conftest test fixtures/bad-plan.json --policy policies/ --all-namespaces --output json
```

### Terraform Validation (no AWS credentials needed)

```bash
cd terraform/baseline && terraform init -backend=false && terraform validate
cd terraform/workload && terraform init -backend=false && terraform validate
```

## Pipeline

Every PR to `main` triggers the 5-step pipeline:

1. **Plan** — `terraform fmt`, `terraform validate`, SHA-256 of plan artifact
2. **Policy Check** — 15 OPA unit tests + Conftest gate (fail-closed)
3. **Apply** — `terraform apply` (requires `AWS_ROLE_ARN` variable + main branch)
4. **Sign** — Cosign keyless signature via GitHub OIDC → Sigstore/Rekor
5. **Upload** — Evidence bundle to GitHub artifact + S3 Object Lock vault

A PR that introduces a policy violation is blocked at Step 2 and cannot merge.

## Evidence Bundle

Each pipeline run produces:

| File | Description |
|---|---|
| `evidence/plan.json` | Terraform plan (JSON) |
| `evidence/plan.json.sha256` | SHA-256 integrity hash |
| `evidence/plan.json.bundle` | Cosign keyless signature bundle |
| `evidence/conftest/results.json` | Conftest policy gate output |

Verify an evidence bundle:

```bash
export VAULT_BUCKET=your-vault-bucket-name
./scripts/verify-evidence.sh evidence/
```

## AWS Deployment (Optional)

To enable real Terraform apply and S3 vault upload:

1. Create an OIDC Identity Provider in your AWS account for `token.actions.githubusercontent.com`
2. Create an IAM role with the [required permissions](terraform/baseline/main.tf)
3. Add GitHub Actions variables:
   - `AWS_ROLE_ARN` — IAM role ARN for OIDC federation
   - `KMS_KEY_ARN` — CMK ARN from baseline module output
   - `VPC_ID` — VPC for security group
   - `VAULT_BUCKET` — S3 Object Lock bucket name from baseline output

## OSCAL

The `oscal/component-definition.json` file documents all five control implementations in OSCAL 1.1.2 format, consumable by GRC platforms (Trestle, Regscale, Drata, etc.).

## License

Apache 2.0 — see [LICENSE](LICENSE).
