# Data handling

How client data is collected, stored and deleted during an AWS security review.

## What is collected

- AWS configuration data read through a read-only role: resource names, ARNs, IAM policies and service settings.
- Scan output, screenshots and review notes.

The role was checked with the IAM policy simulator. It cannot read the contents of S3 objects, DynamoDB items, secrets, parameters or queue messages, and it cannot change anything. It can read configuration, and some configuration values are sensitive, for example Lambda environment variables. These are redacted in the report.

## Storage

- One encrypted volume per client, on a device with full disk encryption.
- Not synced to cloud storage, not included in backups, not sent by email or chat.
- Not uploaded to third-party services, including AI tools, without your written consent.

## Retention

All collected data is deleted within 30 days after the final report, unless we agree otherwise in writing.

## Stricter requirements

If your data must not leave your account, the scan can run inside it and write results to an S3 bucket that you own and delete. This needs extra permissions and setup, agreed in advance.

## Offboarding

1. You delete the CloudFormation stack (or run `terraform destroy`).
2. You confirm the deletion, for example with a screenshot of the stack in `DELETE_COMPLETE` state.
3. I try to assume the role again with the same External ID, before its expiry date, and record the `AccessDenied` response:

   ```bash
   date -u
   aws sts assume-role \
     --role-arn <role-arn> \
     --external-id <external-id> \
     --role-session-name access-removal-check
   ```

4. I delete the collected data and send you the statement below.

Step 3 shows that I can no longer get in. It does not show why, because a deleted role, an expired role and a changed trust policy all return the same error. Step 2 is what shows the role was deleted.

## Data deletion statement

Deleting every copy cannot be proven technically, so it is confirmed in writing:

> **Data deletion statement**
>
> Client: `<client name>`
> Engagement: `<reference>`
>
> On `<date>`, I deleted all data collected from the client during this engagement, including scan output, screenshots and notes.
>
> Retained: `<nothing / final report only>`
>
> Name and signature: `<reviewer>`
