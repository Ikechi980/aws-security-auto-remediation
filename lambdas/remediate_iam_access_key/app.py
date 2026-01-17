"""Disables a compromised IAM access key in a member account via assumed role."""
import os
import boto3
from botocore.exceptions import ClientError

ROLE_NAME = os.environ.get("MEMBER_ASSUME_ROLE_NAME", "SecurityAutoRemediatorExecutionRole")

sts = boto3.client("sts")

def assume_member_role(account_id: str):
    resp = sts.assume_role(
        RoleArn=f"arn:aws:iam::{account_id}:role/{ROLE_NAME}",
        RoleSessionName="security-auto-remediator",
    )
    creds = resp["Credentials"]
    return boto3.client(
        "iam",
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )

def handler(event, context):
    norm = event.get("normalize", {}).get("Payload", {})

    account_id = norm.get("accountId")
    access_key_id = norm.get("accessKeyId")
    user_name = norm.get("userName")

    if not account_id or not access_key_id or not user_name:
        return {"status": "ERROR", "reason": "missing_keys"}

    iam = assume_member_role(account_id)

    try:
        iam.update_access_key(
            UserName=user_name,
            AccessKeyId=access_key_id,
            Status="Inactive",
        )
        return {
            "status": "REMEDIATED",
            "action": "DISABLE_ACCESS_KEY",
            "userName": user_name,
            "accessKeyId": access_key_id,
        }
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code in {"NoSuchEntity"}:
            return {
                "status": "NOOP",
                "reason": "access_key_not_found",
                "userName": user_name,
                "accessKeyId": access_key_id,
            }
        return {"status": "ERROR", "errorCode": code, "message": str(e)}
