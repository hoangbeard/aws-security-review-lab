# Read-only audit role

An IAM role that gives a reviewer read-only access to an AWS account for a security review. It can be created in two ways, and both produce the same role.

## What it allows

- The AWS managed policies `SecurityAudit` and `ViewOnlyAccess`.
- Nothing else: no write access, no changes to your configuration.

The [runbook](../docs/RUNBOOK.md) shows how to check this yourself with the IAM policy simulator.

## How access is limited

| Control | How it works |
|---|---|
| Who | The role trusts one named AWS principal, the reviewer's. |
| External ID | Assuming the role requires a one-per-client External ID, so the reviewer's access cannot be used on someone else's behalf. |
| Expiry | After the expiry date the role cannot be assumed, and a deny policy also stops sessions that were already open. |
| Session length | One set of temporary credentials lasts 1 hour by default. |
| Visibility | Every call the reviewer makes is recorded in your CloudTrail. |

## Option 1: CloudFormation (default)

The reviewer sends you a link and an External ID. You:

1. Sign in to the console of the account to review, then open the link in the same browser.
2. Check that the reviewer's principal and the expiry date match what you agreed.
3. Paste the External ID.
4. Tick the box that allows CloudFormation to create IAM resources, then choose **Create stack**.
5. When the stack is ready, send the `RoleArn` value from the **Outputs** tab back to the reviewer.

Template: [`cloudformation/security-review-access.yaml`](cloudformation/security-review-access.yaml)

## Option 2: Terraform

For clients who manage AWS as code. Files are in [`terraform/`](terraform/):

```bash
terraform -chdir=terraform init
```

```bash
terraform -chdir=terraform apply -var trusted_principal_arn=<arn> -var external_id=<id> -var expires_at=<utc-time>
```

## Removing access

Delete the CloudFormation stack, or run `terraform destroy`. The role disappears and the reviewer is locked out immediately.

## For the reviewer

[`scripts/make_launch_link.py`](../scripts/make_launch_link.py) builds the link and generates a new External ID for each client.
