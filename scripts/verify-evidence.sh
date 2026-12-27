#!/usr/bin/env bash
# verify-evidence.sh — Verify a CGE-P Capstone evidence bundle
# Usage: ./scripts/verify-evidence.sh <evidence-dir>
# Example: ./scripts/verify-evidence.sh evidence/

set -euo pipefail

EVIDENCE_DIR="${1:-evidence}"
PLAN_FILE="$EVIDENCE_DIR/plan.json"
BUNDLE_FILE="$EVIDENCE_DIR/plan.json.bundle"
SHA256_FILE="$EVIDENCE_DIR/plan.json.sha256"
PASS=0
FAIL=0

echo "======================================================================"
echo "  CGE-P Capstone Evidence Verification"
echo "======================================================================"
echo ""

# 1. Integrity: SHA-256 recompute
echo "[1/3] Integrity check — SHA-256 recompute"
if [[ -f "$SHA256_FILE" ]]; then
  EXPECTED=$(cat "$SHA256_FILE" | awk '{print $1}')
  ACTUAL=$(sha256sum "$PLAN_FILE" | awk '{print $1}')
  if [[ "$EXPECTED" == "$ACTUAL" ]]; then
    echo "      PASS: SHA-256 matches ($ACTUAL)"
    ((PASS++))
  else
    echo "      FAIL: SHA-256 mismatch"
    echo "        Expected: $EXPECTED"
    echo "        Actual:   $ACTUAL"
    ((FAIL++))
  fi
else
  echo "      SKIP: $SHA256_FILE not found"
fi

echo ""

# 2. Authenticity: Cosign signature verification against Sigstore/Rekor
echo "[2/3] Authenticity check — Cosign keyless verification"
if command -v cosign &>/dev/null && [[ -f "$BUNDLE_FILE" ]]; then
  if cosign verify-blob "$PLAN_FILE" \
      --bundle "$BUNDLE_FILE" \
      --certificate-identity-regexp='https://github.com/Raedtoumi/cgep-capstone' \
      --certificate-oidc-issuer='https://token.actions.githubusercontent.com' \
      2>&1 | grep -q "Verified OK"; then
    echo "      PASS: Cosign signature verified against Sigstore/Rekor"
    ((PASS++))
  else
    echo "      FAIL: Cosign signature verification failed"
    ((FAIL++))
  fi
elif ! command -v cosign &>/dev/null; then
  echo "      SKIP: cosign not installed (install: https://docs.sigstore.dev/cosign/installation/)"
else
  echo "      SKIP: $BUNDLE_FILE not found"
fi

echo ""

# 3. Preservation: Check S3 Object Lock (requires AWS CLI)
echo "[3/3] Preservation check — S3 Object Lock retention"
VAULT_BUCKET="${VAULT_BUCKET:-}"
RUN_ID="${GITHUB_RUN_ID:-unknown}"
if [[ -n "$VAULT_BUCKET" ]] && command -v aws &>/dev/null; then
  S3_KEY="runs/$RUN_ID/plan.json"
  RETENTION=$(aws s3api get-object-retention \
    --bucket "$VAULT_BUCKET" \
    --key "$S3_KEY" \
    --query 'Retention.Mode' \
    --output text 2>/dev/null || echo "")
  if [[ "$RETENTION" == "COMPLIANCE" ]]; then
    echo "      PASS: Object Lock retention mode is COMPLIANCE"
    ((PASS++))
  else
    echo "      INFO: Retention mode is '${RETENTION:-not set}' (expected COMPLIANCE)"
    echo "      Note: Set VAULT_BUCKET env var and ensure run $RUN_ID evidence is uploaded"
  fi
else
  echo "      SKIP: Set VAULT_BUCKET env var and ensure AWS CLI is configured"
fi

echo ""
echo "======================================================================"
echo "  Results: $PASS check(s) passed, $FAIL check(s) failed"
echo "======================================================================"
[[ $FAIL -eq 0 ]]
