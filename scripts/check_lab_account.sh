#!/usr/bin/env bash
# Read-only check: is this AWS account empty enough to host the lab?
# Usage: scripts/check_lab_account.sh [aws-profile]
# Without a profile, the AWS CLI picks up credentials as usual (environment variables first).
# The output shows only the last 4 digits of the account ID, so it is safe to share.
set -uo pipefail

profile=${1:-}
region=us-east-1

if [ -n "$profile" ]; then
  credentials="profile $profile"
elif [ -n "${AWS_ACCESS_KEY_ID:-}" ]; then
  credentials="environment variables"
else
  credentials="default AWS CLI credentials"
fi

run() { aws ${profile:+--profile "$profile"} --region "$region" --output text "$@" 2>&1; }

row() { printf '%-26s %s\n' "$1" "$2"; }

# check <label> <aws arguments...>
check() {
  local label=$1 out
  shift
  if out=$(run "$@"); then
    row "$label" "${out:-none}"
  else
    case $out in
      *NoSuchEntity* | *"not subscribed"*) row "$label" "none" ;;
      *) row "$label" "could not check" ;;
    esac
  fi
}

count() {
  local out
  if out=$(run "$@"); then printf '%s' "$out"; else printf '?'; fi
}

if ! account=$(run sts get-caller-identity --query Account); then
  echo "Cannot sign in with $credentials:" >&2
  echo "$account" >&2
  exit 1
fi

org=$(run organizations describe-organization --query Organization.MasterAccountId)
case $org in
  "$account") org="MANAGEMENT account (do not use)" ;;
  *AWSOrganizationsNotInUseException*) org="not in an organization" ;;
  *"error occurred"*) org="could not check" ;;
  *) org="member account" ;;
esac

echo "Using: $credentials"
row "Account ID ends in" "${account: -4}"
row "Organization" "$org"
check "IAM users" iam list-users --query 'length(Users)'
check "S3 buckets" s3api list-buckets --query 'length(Buckets)'
check "CloudTrail trails" cloudtrail describe-trails --query 'length(trailList)'
check "GuardDuty detectors" guardduty list-detectors --query 'length(DetectorIds)'
check "Config recorders" configservice describe-configuration-recorders --query 'length(ConfigurationRecorders)'
check "Security Hub since" securityhub describe-hub --query SubscribedAt
check "Password policy length" iam get-account-password-policy --query PasswordPolicy.MinimumPasswordLength

echo
echo "Workloads by region (only regions with something are listed):"
if ! regions=$(run ec2 describe-regions --query 'Regions[].RegionName'); then
  echo "  could not list regions"
  exit 1
fi

found=0
for region in $regions; do
  # Terminated instances stay listed for about an hour, so they are left out.
  ec2=$(count ec2 describe-instances \
    --filters Name=instance-state-name,Values=pending,running,shutting-down,stopping,stopped \
    --query 'length(Reservations[].Instances[])')
  fn=$(count lambda list-functions --query 'length(Functions)')
  db=$(count rds describe-db-instances --query 'length(DBInstances)')
  if [ "$ec2 $fn $db" != "0 0 0" ]; then
    printf '  %-16s EC2=%s Lambda=%s RDS=%s\n' "$region" "$ec2" "$fn" "$db"
    found=1
  fi
done
if [ "$found" -eq 0 ]; then echo "  none"; fi
