"""Revokes security group ingress rules that expose sensitive ports to the world."""
import os
import boto3
from botocore.exceptions import ClientError

SENSITIVE_PORTS = {22, 3389, 3306, 5432, 27017, 9200}
ROLE_NAME = os.environ.get("MEMBER_ASSUME_ROLE_NAME", "SecurityAutoRemediatorExecutionRole")

sts = boto3.client("sts")

def assume_member_role(account_id: str, region: str):
    resp = sts.assume_role(
        RoleArn=f"arn:aws:iam::{account_id}:role/{ROLE_NAME}",
        RoleSessionName="security-auto-remediator",
    )
    creds = resp["Credentials"]
    return boto3.client(
        "ec2",
        region_name=region,
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )

def handler(event, context):
    norm = event.get("normalize", {}).get("Payload", {})

    account_id = norm.get("accountId")
    region = norm.get("region")
    sg_id = norm.get("resourceId") or norm.get("securityGroupId")
    violations = norm.get("violations", [])

    if not account_id or not region or not sg_id:
        return {"status": "ERROR", "reason": "missing_keys"}

    ec2 = assume_member_role(account_id, region)

    ip_permissions = []
    for v in violations:
        from_port = int(v.get("fromPort"))
        to_port = int(v.get("toPort"))
        proto = v.get("protocol", "tcp")

        if from_port not in SENSITIVE_PORTS and to_port not in SENSITIVE_PORTS:
            continue

        perm = {
            "IpProtocol": proto,
            "FromPort": from_port,
            "ToPort": to_port,
        }

        if v.get("ipVersion") == "ipv6":
            perm["Ipv6Ranges"] = [{"CidrIpv6": v.get("cidr")}]
        else:
            perm["IpRanges"] = [{"CidrIp": v.get("cidr")}]

        ip_permissions.append(perm)

    if not ip_permissions:
        return {"status": "NOOP", "reason": "no_sensitive_violations"}

    try:
        ec2.revoke_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=ip_permissions,
        )
        return {"status": "REMEDIATED", "action": "REVOKE_SG_RULES", "securityGroupId": sg_id, "count": len(ip_permissions)}
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code in {"InvalidPermission.NotFound"}:
            return {"status": "NOOP", "reason": "rule_already_removed", "securityGroupId": sg_id}
        return {"status": "ERROR", "errorCode": code, "message": str(e)}
