#!/usr/bin/env bash
# Run Prowler against the lab account through the read-only audit role.
#
# Needs Docker, plus these in your shell:
#   ROLE_ARN     ARN of the audit role
#   EXTERNAL_ID  External ID for this client
#   AWS credentials (AWS_ACCESS_KEY_ID, ...), used only to assume the audit role
#
# Results go to output/prowler, which git ignores. They contain the account ID: never commit them.
# For a client, set PROWLER_OUTPUT to a folder on the encrypted volume of that client
# (see docs/DATA_HANDLING.md), so that nothing is written to the repository folder.
set -euo pipefail

IMAGE=prowlercloud/prowler:5.55.0
REGION=${PROWLER_REGION:-us-east-1}

: "${ROLE_ARN:?set ROLE_ARN to the ARN of the audit role}"
: "${EXTERNAL_ID:?set EXTERNAL_ID to the External ID of this client}"
: "${AWS_ACCESS_KEY_ID:?export your AWS credentials first}"
: "${AWS_SECRET_ACCESS_KEY:?export your AWS credentials first}"

out=${PROWLER_OUTPUT:-$PWD/output/prowler}
mkdir -p "$out"
out=$(cd "$out" && pwd)

docker run --rm \
  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
  -v "$out:/home/prowler/output" \
  "$IMAGE" aws \
  --role "$ROLE_ARN" \
  --external-id "$EXTERNAL_ID" \
  --region "$REGION" \
  --output-formats csv json-ocsf html \
  --output-directory /home/prowler/output \
  --output-filename lab \
  --ignore-exit-code-3 \
  --no-banner

echo
echo "Results are in $out"
