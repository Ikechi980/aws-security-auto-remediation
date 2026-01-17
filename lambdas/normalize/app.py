"""Normalizes security events into control-specific payloads for the Step Functions workflow."""
import json
import urllib.parse

SENSITIVE_PORTS = {22, 3389, 3306, 5432, 27017, 9200}

S3_BPA_EVENTS = {
    "PutBucketPublicAccessBlock",
    "DeletePublicAccessBlock"
}

BPA_FLAGS = [
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets"
]

GUARDDUTY_COMPROMISE_TYPES = {
    "CredentialAccess:IAMUser/CompromisedCredentials"
}

SECURITY_HUB_COMPROMISE_TYPES = {
    "TTPs/CompromisedCredentials"
}

ACCESS_ANALYZER_FINDING_TYPES = {
    "ExternalAccess"
}

IAM_POLICY_EVENTS = {
    "PutRolePolicy",
    "UpdateAssumeRolePolicy"
}

def _role_name_from_arn(role_arn):
    if not role_arn:
        return None
    if ":role/" in role_arn:
        return role_arn.split(":role/", 1)[1]
    return role_arn.split("/")[-1]

def _extract_actor(detail):
    identity = detail.get("userIdentity") or {}
    if not identity:
        return None
    return {
        "type": identity.get("type"),
        "userName": identity.get("userName"),
        "principalId": identity.get("principalId"),
        "arn": identity.get("arn"),
        "accessKeyId": identity.get("accessKeyId")
    }

def _parse_policy_document(doc):
    if not doc:
        return None
    if isinstance(doc, dict):
        return doc
    if isinstance(doc, str):
        decoded = urllib.parse.unquote(doc)
        try:
            return json.loads(decoded)
        except Exception:
            return None
    return None

def _ensure_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]

def _list_has_wildcard(values):
    for value in _ensure_list(values):
        if value == "*":
            return True
        if isinstance(value, str) and "*" in value:
            return True
    return False

def _principal_has_wildcard(principal):
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for _, val in principal.items():
            if _list_has_wildcard(val):
                return True
    return False

def _policy_has_wildcards(doc, include_principal=False):
    if not doc:
        return False, []
    statements = doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    violations = []
    for stmt in statements:
        if not isinstance(stmt, dict):
            continue
        if stmt.get("Effect") != "Allow":
            continue
        if include_principal and _principal_has_wildcard(stmt.get("Principal")):
            violations.append("principal=*")
        if _list_has_wildcard(stmt.get("Action")):
            violations.append("action=*")
        if _list_has_wildcard(stmt.get("Resource")):
            violations.append("resource=*")
    return bool(violations), sorted(set(violations))

def _extract_security_hub_access_key(finding):
    resources = finding.get("Resources", []) or []
    for resource in resources:
        if resource.get("Type") != "AwsIamAccessKey":
            continue
        details = (resource.get("Details", {}) or {}).get("AwsIamAccessKey", {}) or {}
        return details.get("AccessKeyId"), details.get("UserName")
    return None, None

def handler(event, context):
    # EventBridge wrapper
    detail = event.get("detail", event)

    event_source_top = event.get("source")
    detail_type = event.get("detail-type") or event.get("detailType")
    actor = _extract_actor(detail)
    actor_arn = actor.get("arn") if isinstance(actor, dict) else None

    account_id = detail.get("recipientAccountId") or detail.get("account") or event.get("account")
    region = detail.get("awsRegion") or event.get("region")
    event_name = detail.get("eventName")
    event_time = detail.get("eventTime") or event.get("time")
    event_source = detail.get("eventSource")

    # -----------------------------
    # GUARDDUTY COMPROMISED IAM KEY
    # -----------------------------
    if event_source_top == "aws.guardduty" and detail_type == "GuardDuty Finding":
        finding_type = detail.get("type")
        if finding_type not in GUARDDUTY_COMPROMISE_TYPES:
            return {
                "controlId": "NO_MATCH",
                "reason": "guardduty_non_compromise",
                "eventName": detail_type
            }

        key_details = detail.get("resource", {}).get("accessKeyDetails", {}) or {}
        access_key_id = key_details.get("accessKeyId")
        user_name = key_details.get("userName") or key_details.get("principalName")
        account_id = detail.get("accountId") or account_id

        if not access_key_id or not user_name or not account_id:
            return {
                "controlId": "NO_MATCH",
                "reason": "guardduty_missing_key_details",
                "eventName": detail_type
            }

        return {
            "controlId": "IAM_ACCESS_KEY_COMPROMISED",
            "accountId": account_id,
            "region": region,
            "eventTime": event_time,
            "eventName": detail_type,
            "resourceId": f"accesskey:{access_key_id}",
            "accessKeyId": access_key_id,
            "userName": user_name,
            "findingType": finding_type,
            "violations": [],
            "actor": actor,
            "actorArn": actor_arn
        }

    # -----------------------------
    # SECURITY HUB COMPROMISED KEY
    # -----------------------------
    if event_source_top == "aws.securityhub" and detail_type == "Security Hub Findings - Imported":
        findings = detail.get("findings", []) or []
        finding = findings[0] if findings else {}
        types = set(finding.get("Types", []) or [])
        if not types.intersection(SECURITY_HUB_COMPROMISE_TYPES):
            return {
                "controlId": "NO_MATCH",
                "reason": "securityhub_non_compromise",
                "eventName": detail_type
            }

        access_key_id, user_name = _extract_security_hub_access_key(finding)
        account_id = finding.get("AwsAccountId") or account_id
        event_time = finding.get("CreatedAt") or event_time

        if not access_key_id or not user_name or not account_id:
            return {
                "controlId": "NO_MATCH",
                "reason": "securityhub_missing_key_details",
                "eventName": detail_type
            }

        return {
            "controlId": "IAM_ACCESS_KEY_COMPROMISED",
            "accountId": account_id,
            "region": region,
            "eventTime": event_time,
            "eventName": detail_type,
            "resourceId": f"accesskey:{access_key_id}",
            "accessKeyId": access_key_id,
            "userName": user_name,
            "findingType": list(types),
            "violations": [],
            "actor": actor,
            "actorArn": actor_arn
        }

    # -----------------------------
    # ACCESS ANALYZER OVERBROAD ROLE
    # -----------------------------
    if event_source_top == "aws.access-analyzer" and detail_type == "Access Analyzer Finding":
        finding_type = detail.get("findingType")
        if finding_type not in ACCESS_ANALYZER_FINDING_TYPES:
            return {
                "controlId": "NO_MATCH",
                "reason": "access_analyzer_non_external",
                "eventName": detail_type
            }

        if detail.get("status") != "ACTIVE":
            return {
                "controlId": "NO_MATCH",
                "reason": "access_analyzer_inactive",
                "eventName": detail_type
            }

        resource_type = detail.get("resourceType")
        role_arn = detail.get("resource")
        role_name = _role_name_from_arn(role_arn)
        account_id = detail.get("resourceOwnerAccount") or account_id

        if resource_type != "AWS::IAM::Role" or not role_arn or not role_name or not account_id:
            return {
                "controlId": "NO_MATCH",
                "reason": "access_analyzer_missing_role",
                "eventName": detail_type
            }

        return {
            "controlId": "IAM_ROLE_OVERPERMISSIVE",
            "accountId": account_id,
            "region": region,
            "eventTime": event_time,
            "eventName": detail_type,
            "resourceId": role_arn,
            "roleArn": role_arn,
            "roleName": role_name,
            "findingType": finding_type,
            "violations": [],
            "actor": actor,
            "actorArn": actor_arn
        }

    # -----------------------------
    # IAM POLICY WILDCARDS (ROLE)
    # -----------------------------
    if event_source == "iam.amazonaws.com" and event_name in IAM_POLICY_EVENTS:
        req = detail.get("requestParameters", {}) or {}
        role_name = req.get("roleName")
        policy_doc = _parse_policy_document(req.get("policyDocument"))

        include_principal = event_name == "UpdateAssumeRolePolicy"
        has_wildcards, violations = _policy_has_wildcards(policy_doc, include_principal=include_principal)

        if not has_wildcards or not role_name:
            return {
                "controlId": "NO_MATCH",
                "reason": "iam_policy_not_overbroad_or_missing_role",
                "eventName": event_name
            }

        role_arn = f"arn:aws:iam::{account_id}:role/{role_name}" if account_id else None

        return {
            "controlId": "IAM_ROLE_OVERPERMISSIVE",
            "accountId": account_id,
            "region": region,
            "eventTime": event_time,
            "eventName": event_name,
            "resourceId": role_arn or role_name,
            "roleName": role_name,
            "policyType": "trust" if include_principal else "inline",
            "violations": violations,
            "findingType": None,
            "actor": actor,
            "actorArn": actor_arn
        }

    # -----------------------------
    # S3 BUCKET PUBLIC ACCESS BLOCK
    # -----------------------------
    if event_source == "s3.amazonaws.com" and event_name in S3_BPA_EVENTS:
        req = detail.get("requestParameters", {}) or {}
        bucket = req.get("bucketName")
        cfg = req.get("PublicAccessBlockConfiguration", {}) or {}

        violations = []
        for flag in BPA_FLAGS:
            if cfg.get(flag) is False:
                violations.append(f"{flag}=false")

        if violations and bucket:
            return {
                "controlId": "S3_BPA_DISABLED",
                "accountId": account_id,
                "region": region,
                "eventTime": event_time,
                "eventName": event_name,
                "resourceId": f"bucket:{bucket}",
                "violations": violations,
                "findingType": None,
                "actor": actor,
                "actorArn": actor_arn
            }

        return {
            "controlId": "NO_MATCH",
            "reason": "bpa_enabled_or_missing_bucket",
            "eventName": event_name
        }

    # -----------------------------
    # SECURITY GROUP OPEN TO WORLD
    # -----------------------------
    if event_name not in ("AuthorizeSecurityGroupIngress", "RevokeSecurityGroupIngress"):
        return {
            "controlId": "NO_MATCH",
            "reason": "unsupported_event",
            "eventName": event_name
        }

    req = detail.get("requestParameters", {}) or {}
    group_id = req.get("groupId")

    ip_permissions = req.get("ipPermissions", {}) or {}
    items = ip_permissions.get("items", []) or []

    violations = []

    for perm in items:
        ip_proto = perm.get("ipProtocol")
        from_port = perm.get("fromPort")
        to_port = perm.get("toPort")

        if ip_proto not in ("tcp", "6"):
            continue
        if from_port is None or to_port is None:
            continue

        if not any(p in range(int(from_port), int(to_port) + 1) for p in SENSITIVE_PORTS):
            continue

        for r in (perm.get("ipRanges", {}) or {}).get("items", []):
            if r.get("cidrIp") == "0.0.0.0/0":
                violations.append({
                    "ipVersion": "ipv4",
                    "cidr": "0.0.0.0/0",
                    "fromPort": int(from_port),
                    "toPort": int(to_port),
                    "protocol": "tcp"
                })

        for r in (perm.get("ipv6Ranges", {}) or {}).get("items", []):
            if r.get("cidrIpv6") == "::/0":
                violations.append({
                    "ipVersion": "ipv6",
                    "cidr": "::/0",
                    "fromPort": int(from_port),
                    "toPort": int(to_port),
                    "protocol": "tcp"
                })

    if not violations or not group_id:
        return {
            "controlId": "NO_MATCH",
            "reason": "no_violation_or_missing_group",
            "eventName": event_name
        }

    return {
        "controlId": "SG_OPEN_WORLD",
        "accountId": account_id,
        "region": region,
        "eventTime": event_time,
        "eventName": event_name,
        "resourceId": group_id,
        "violations": violations,
        "findingType": None,
        "actor": actor,
        "actorArn": actor_arn
    }
