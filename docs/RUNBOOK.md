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

## Create the audit role in the lab

In the lab one account plays both parts: you act as the client who creates the role, then as the reviewer who assumes it. Run these from the repository root, in one terminal window, signed in to the lab account.

Generate an External ID. It lives in this shell session, so keep the window open:

```bash
export EXTERNAL_ID="sr-$(openssl rand -hex 16)"
```

Create the role (expires in 7 days):

```bash
aws cloudformation deploy \
  --region us-east-1 \
  --stack-name SecurityReviewAccess \
  --template-file audit-role/cloudformation/security-review-access.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    TrustedPrincipalArn="arn:aws:iam::$(aws sts get-caller-identity --query Account --output text):root" \
    ExternalId="$EXTERNAL_ID" \
    ExpiresAt="$(date -u -v+7d +%Y-%m-%dT%H:%M:%SZ)"
```

Read the role ARN from the stack outputs:

```bash
export ROLE_ARN=$(aws cloudformation describe-stacks --region us-east-1 --stack-name SecurityReviewAccess --query 'Stacks[0].Outputs[?OutputKey==`RoleArn`].OutputValue' --output text)
```

Test that the External ID is enforced. Without it, this must fail with `AccessDenied`:

```bash
aws sts assume-role --role-arn "$ROLE_ARN" --role-session-name no-external-id
```

With it, this must print the ARN of the assumed role:

```bash
aws sts assume-role --role-arn "$ROLE_ARN" --role-session-name with-external-id --external-id "$EXTERNAL_ID" --query AssumedRoleUser.Arn --output text
```

## Check what the audit role can do

Do this before you promise a client anything about what the role can read. The simulator evaluates the role's real policies:

```bash
aws iam simulate-principal-policy \
  --policy-source-arn "$ROLE_ARN" \
  --action-names s3:GetObject dynamodb:GetItem dynamodb:Scan secretsmanager:GetSecretValue ssm:GetParameter kms:Decrypt sqs:ReceiveMessage lambda:GetFunction lambda:GetFunctionConfiguration iam:CreateUser ec2:ModifyInstanceAttribute \
  --query 'EvaluationResults[].[EvalActionName,EvalDecision]' \
  --output text
```

`allowed` means the role can do it; `implicitDeny` means it cannot. The last two actions are controls and must be denied.

Expected result: everything is `implicitDeny` except `lambda:GetFunctionConfiguration`, which is `allowed`. That is how the review can see environment variables, and why they are redacted in the report. Because `lambda:GetFunction` is denied, the role cannot download function code, so Prowler's check for secrets in Lambda code does not run.

## Scan the lab with Prowler

Do this before enabling IAM Access Analyzer, so that the scan reports it as missing.

Use the same terminal as the previous section: it holds `ROLE_ARN`, `EXTERNAL_ID` and your AWS credentials. The credentials are only used to assume the audit role; Prowler then reads the account as that role.

```bash
scripts/run_prowler.sh
```

The first run downloads the Prowler image (about 760 MB) and the scan takes a few minutes. Only `us-east-1` is scanned, because that is where the lab lives; set `PROWLER_REGION` to scan another region.

Results are written to `output/prowler` as CSV, JSON and HTML. They contain the account ID and are ignored by git, so never copy them into the repository. To read the HTML report:

```bash
open output/prowler/lab.html
```

## Enable IAM Access Analyzer

Use your admin credentials here. The audit role is read-only and cannot create anything, which is the point: enabling a service is a change that the account owner makes.

```bash
aws accessanalyzer create-analyzer --region us-east-1 --analyzer-name seclab-external --type ACCOUNT
```

Wait a few minutes for the first analysis, then read the findings:

```bash
aws accessanalyzer list-findings-v2 --region us-east-1 --analyzer-arn "$(aws accessanalyzer list-analyzers --region us-east-1 --query 'analyzers[?name==`seclab-external`].arn | [0]' --output text)" --query 'findings[].[resourceType,resource,status]' --output text
```

An empty result is expected: nothing in the lab is shared outside the account, and a role that trusts its own account is not external access.

## Destroy the lab

Delete the Access Analyzer and the audit role stack first, then the lab:

```bash
aws accessanalyzer delete-analyzer --region us-east-1 --analyzer-name seclab-external
```

```bash
aws cloudformation delete-stack --region us-east-1 --stack-name SecurityReviewAccess
```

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

### `Invalid principal in policy` when creating the audit role

The trusted principal is a role or user that does not exist in the account you named. Check the ARN, or use the account root.

### `AccessDenied` when assuming the audit role with the right External ID

The usual causes are an expired `ExpiresAt`, a role ARN from a different stack, or your own identity lacking `sts:AssumeRole`.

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
