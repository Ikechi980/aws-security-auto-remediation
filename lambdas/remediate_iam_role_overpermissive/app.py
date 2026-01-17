"""Detaches managed policies and deletes inline policies from an over-permissive IAM role."""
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
    role_name = norm.get("roleName")

    if not account_id or not role_name:
        return {"status": "ERROR", "reason": "missing_keys"}

    iam = assume_member_role(account_id)

    detached = []
    deleted_inline = []

    try:
        attached = iam.list_attached_role_policies(RoleName=role_name).get("AttachedPolicies", [])
        for policy in attached:
            arn = policy.get("PolicyArn")
            if not arn:
                continue
            iam.detach_role_policy(RoleName=role_name, PolicyArn=arn)
            detached.append(arn)

        inline_names = iam.list_role_policies(RoleName=role_name).get("PolicyNames", [])
        for name in inline_names:
            iam.delete_role_policy(RoleName=role_name, PolicyName=name)
            deleted_inline.append(name)

        return {
            "status": "REMEDIATED",
            "action": "DETACH_ROLE_POLICIES",
            "roleName": role_name,
            "detachedManagedPolicies": detached,
            "deletedInlinePolicies": deleted_inline,
        }
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code in {"NoSuchEntity"}:
            return {"status": "NOOP", "reason": "role_not_found", "roleName": role_name}
        return {"status": "ERROR", "errorCode": code, "message": str(e)}
