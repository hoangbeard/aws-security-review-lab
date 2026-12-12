#!/usr/bin/env python3
"""Build the one-click CloudFormation link for a client and generate their External ID.

The link opens the AWS console with the stack form prefilled. The client only pastes the
External ID, which is deliberately not part of the link. Use one External ID per client.

The template must be reachable over HTTPS from an S3 bucket: CloudFormation does not accept
other hosts for this kind of link.
"""

import argparse
import re
import secrets
import sys
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

CONSOLE = "https://{region}.console.aws.amazon.com/cloudformation/home?region={region}"
PRINCIPAL = re.compile(r"^arn:aws:iam::[0-9]{12}:(root|role/.+|user/.+)$")


def build_link(template_url: str, principal_arn: str, expires_at: str, region: str, stack_name: str) -> str:
    params = {
        "templateURL": template_url,
        "stackName": stack_name,
        "param_TrustedPrincipalArn": principal_arn,
        "param_ExpiresAt": expires_at,
    }
    query = "&".join(f"{key}={quote(value, safe='')}" for key, value in params.items())
    return f"{CONSOLE.format(region=region)}#/stacks/quickcreate?{query}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--template-url", required=True, help="HTTPS URL of the template in S3")
    parser.add_argument("--principal-arn", required=True, help="your AWS principal, usually a role ARN")
    parser.add_argument("--days", type=int, default=30, help="days until access expires (default 30)")
    parser.add_argument("--region", default="us-east-1", help="region of the stack (default us-east-1)")
    parser.add_argument("--stack-name", default="SecurityReviewAccess")
    args = parser.parse_args()

    if not args.template_url.startswith("https://"):
        sys.exit("--template-url must start with https://")
    if not PRINCIPAL.match(args.principal_arn):
        sys.exit("--principal-arn must be the ARN of an account root, a role or a user")
    if not 1 <= args.days <= 90:
        sys.exit("--days must be between 1 and 90")

    expires = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(days=args.days)
    expires_at = expires.strftime("%Y-%m-%dT%H:%M:%SZ")
    external_id = "sr-" + secrets.token_hex(16)

    print("Launch link (send to the client):")
    print(build_link(args.template_url, args.principal_arn, expires_at, args.region, args.stack_name))
    print()
    print("External ID (send to the client; record it in your private client register):")
    print(external_id)
    print()
    print(f"Access expires: {expires_at}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
