# Runbook

Sections are added as each part of the project is built.

## Setup

Install the tools used by the commit checks (macOS):

```bash
brew install gitleaks pre-commit
```

Enable the checks in your clone:

```bash
pre-commit install
```

Every commit is then checked for secrets, AWS account IDs, email addresses, Terraform state and raw scan output.

## Choose the lab account

The lab is insecure on purpose and the scan reads the whole account, so use an account that holds nothing you care about.

Check a candidate (read-only calls, takes about a minute). With temporary credentials exported as environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`):

```bash
scripts/check_lab_account.sh
```

Or with a named AWS CLI profile (`aws configure list-profiles` shows them):

```bash
scripts/check_lab_account.sh <profile>
```

Confirm that the last 4 digits of the account ID in the output belong to the account you meant.

A member account of an AWS Organization is fine, but the organization may already apply a trail, GuardDuty, Config or restrictive policies to it.

A good lab account:

- is not the management account of an AWS Organization, and is not a work or production account
- has no EC2 instances, Lambda functions, RDS databases or S3 buckets you need
- has no CloudTrail trail, GuardDuty detector, Config recorder or Security Hub, because the lab reports these as missing
- has no password policy, for the same reason

## Deploy the lab

Estimated cost in `us-east-1`: about $0.12 a day, under $4 if left running for a month.

| Resource | Per month |
|---|---|
| EC2 `t4g.nano` | about $3.10 |
| EBS gp3, 8 GB | about $0.65 |
| S3, two buckets with a few log files | under $0.05 |
| CloudTrail (first copy of management events), IAM, VPC, idle Lambda | free |

Run these from the repository root, signed in to the lab account.

Create your variables file, then open it and type the lab account ID:

```bash
cp lab/terraform.tfvars.example lab/terraform.tfvars
```

```bash
terraform -chdir=lab init
```

Review the plan. A first run shows `18 to add`:

```bash
terraform -chdir=lab plan -out=lab.tfplan
```

```bash
terraform -chdir=lab apply lab.tfplan
```

## Destroy the lab

```bash
terraform -chdir=lab destroy
```

Then confirm the account is empty again:

```bash
scripts/check_lab_account.sh
```

## Common errors

### `AWS account ID not allowed`

You are signed in to a different account from the one in `lab/terraform.tfvars`. This guard is working: switch credentials.

### `ExpiredToken`

The temporary credentials have expired. Export new ones and run the command again.

### `AccessDenied ... explicit deny in a service control policy`

Your AWS Organization blocks that setting. Use an account that the policy does not apply to, or adjust the policy for the lab account.

### Commit blocked: `possible AWS account ID` or `email address`

Replace the value with a placeholder (`111122223333`, `name@example.com`) and stage the file again. Do not skip the check with `--no-verify`.

### Commit blocked: `this file must never be committed`

The file is Terraform state, a variables file, a plan or raw output. Unstage it:

```bash
git restore --staged <file>
```

In a repository with no commits yet, use `git rm --cached <file>` instead.
