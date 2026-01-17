"""Formats workflow context into JSON SNS messages for detected and outcome notifications."""
import json


def _get_actor_arn(norm):
    return norm.get("actorArn") or (norm.get("actor") or {}).get("arn")


def handler(event, context):
    stage = event.get("stage")
    status = event.get("status")
    ctx = event.get("context", {}) or {}

    norm = (ctx.get("normalize") or {}).get("Payload", {}) or {}
    policy = (ctx.get("policy") or {}).get("Payload", {}) or {}
    remediation = (ctx.get("remediation") or {}).get("Payload", {}) or {}

    control_id = norm.get("controlId")
    account_id = norm.get("accountId")
    region = norm.get("region")
    event_time = norm.get("eventTime")
    event_name = norm.get("eventName")
    resource_id = norm.get("resourceId")
    actor_arn = _get_actor_arn(norm)
    violations = norm.get("violations")
    finding_type = norm.get("findingType")

    policy_mode = policy.get("mode")
    remediation_status = remediation.get("status")

    base = {
        "Stage": stage,
        "ControlId": control_id,
        "AccountId": account_id,
        "Region": region,
        "ResourceId": resource_id,
        "ActorArn": actor_arn,
    }

    if stage == "DETECTED":
        base.update({
            "EventTime": event_time,
            "EventName": event_name,
            "Violations": violations,
            "FindingType": finding_type,
        })
        return {"message": json.dumps(base, indent=2)}

    if stage == "OUTCOME" and status == "APPROVAL_REQUIRED":
        base.update({
            "Status": "APPROVAL_REQUIRED",
            "PolicyMode": policy_mode,
        })
        return {"message": json.dumps(base, indent=2)}

    base.update({
        "Status": remediation_status,
        "PolicyMode": policy_mode,
        "Remediation": remediation,
    })
    return {"message": json.dumps(base, indent=2)}
