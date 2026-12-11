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

List your AWS CLI profiles:

```bash
aws configure list-profiles
```

Check a candidate (read-only calls, takes about a minute):

```bash
scripts/check_lab_account.sh <profile>
```

A good lab account:

- is not the management account of an AWS Organization, and is not a work or production account
- has no EC2 instances, Lambda functions, RDS databases or S3 buckets you need
- has no CloudTrail trail, GuardDuty detector, Config recorder or Security Hub, because the lab reports these as missing
- has no password policy, for the same reason

## Common errors

### Commit blocked: `possible AWS account ID` or `email address`

Replace the value with a placeholder (`111122223333`, `name@example.com`) and stage the file again. Do not skip the check with `--no-verify`.

### Commit blocked: `this file must never be committed`

The file is Terraform state, a variables file, a plan or raw output. Unstage it:

```bash
git restore --staged <file>
```

In a repository with no commits yet, use `git rm --cached <file>` instead.
