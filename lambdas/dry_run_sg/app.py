"""Builds and logs a dry-run remediation plan for SG violations during approval gating."""
import json
import logging

logger = logging.getLogger()
logger.setLevel(logging.INFO)

def handler(event, context):
    payload = event.get("normalize", {}).get("Payload", {})
    violations = payload.get("violations", [])
    sg_id = payload.get("resourceId")
    account = payload.get("accountId")
    region = payload.get("region")

    plan = {
        "action": "REVOKE_SG_RULES",
        "securityGroupId": sg_id,
        "accountId": account,
        "region": region,
        "violations": violations
    }

    logger.info("DRY_RUN_PLAN: %s", json.dumps(plan))

    return {
        "status": "DRY_RUN_ONLY",
        "plan": plan
    }
