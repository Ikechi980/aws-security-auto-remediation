"""Re-enables S3 Block Public Access at the bucket or account scope."""
import os
import boto3

ROLE_NAME = os.environ.get(
    "MEMBER_ASSUME_ROLE_NAME",
    "SecurityAutoRemediatorExecutionRole"
)

BPA_CONFIG = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}

sts = boto3.client("sts")

def assume_member_creds(account_id: str, region: str):
    resp = sts.assume_role(
        RoleArn=f"arn:aws:iam::{account_id}:role/{ROLE_NAME}",
        RoleSessionName="security-auto-remediator",
    )
    return resp["Credentials"]

def handler(event, context):
    payload = event.get("normalize", {}).get("Payload", {}) or event

    account_id = payload.get("accountId")
    region = payload.get("region")
    resource_id = payload.get("resourceId")

    if not account_id or not region or not resource_id:
        return {"status": "ERROR", "reason": "missing_required_fields"}

    creds = assume_member_creds(account_id, region)

    # Bucket-level remediation
    if resource_id.startswith("bucket:"):
        bucket = resource_id.split("bucket:", 1)[1]

        s3 = boto3.client(
            "s3",
            region_name=region,
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )

        s3.put_public_access_block(
            Bucket=bucket,
            PublicAccessBlockConfiguration=BPA_CONFIG
        )

        return {
            "status": "REMEDIATED",
            "scope": "bucket",
            "bucket": bucket
        }

    # Account-level remediation
    if resource_id == "account":
        s3control = boto3.client(
            "s3control",
            region_name=region,
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )

        s3control.put_public_access_block(
            AccountId=account_id,
            PublicAccessBlockConfiguration=BPA_CONFIG
        )

        return {
            "status": "REMEDIATED",
            "scope": "account",
            "accountId": account_id
        }

    return {"status": "NO_ACTION"}
