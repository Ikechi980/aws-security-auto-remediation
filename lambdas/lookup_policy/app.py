"""Resolves the effective remediation mode from DynamoDB policies and account environment tags."""
import os
import boto3

TABLE = os.environ["POLICY_TABLE"]
ORG_ID = os.environ["ORG_ID"]
PROD_TAG_KEY = os.environ.get("PROD_TAG_KEY", "Environment")
PROD_TAG_VALUE = os.environ.get("PROD_TAG_VALUE", "prod")

dynamodb = boto3.resource("dynamodb")
org = boto3.client("organizations")
table = dynamodb.Table(TABLE)

def _get_policy(pk, sk):
    resp = table.get_item(Key={"pk": pk, "sk": sk})
    return resp.get("Item")

def _is_prod_account(account_id):
    try:
        resp = org.list_tags_for_resource(ResourceId=account_id)
        tags = {t["Key"]: t["Value"] for t in resp.get("Tags", [])}
        return tags.get(PROD_TAG_KEY) == PROD_TAG_VALUE
    except Exception:
        # Fail safe = treat as prod
        return True

def handler(event, context):
    payload = event.get("normalize", {}).get("Payload", {})
    account_id = payload.get("accountId")
    control_id = payload.get("controlId")

    if not account_id or not control_id:
        return {
            "mode": "APPROVAL_REQUIRED",
            "source": "MISSING_KEYS"
        }

    sk = f"CONTROL#{control_id}"

    # 1️⃣ Account explicit override (highest priority)
    acct_policy = _get_policy(f"ACCOUNT#{account_id}", sk)
    if acct_policy:
        return {
            "mode": acct_policy.get("mode", "APPROVAL_REQUIRED"),
            "owner": acct_policy.get("owner"),
            "notify": acct_policy.get("notify"),
            "source": "ACCOUNT_OVERRIDE"
        }

    # 2️⃣ Org policy + account tag
    org_policy = _get_policy(f"ORG#{ORG_ID}", sk)
    is_prod = _is_prod_account(account_id)

    if org_policy:
        if is_prod:
            return {
                "mode": org_policy.get("mode_prod", org_policy.get("mode", "APPROVAL_REQUIRED")),
                "owner": org_policy.get("owner"),
                "notify": org_policy.get("notify"),
                "source": "ORG_POLICY_PROD"
            }
        else:
            return {
                "mode": org_policy.get("mode_nonprod", "ENFORCE"),
                "owner": org_policy.get("owner"),
                "notify": org_policy.get("notify"),
                "source": "ORG_POLICY_NONPROD"
            }

    # 3️⃣ Final safety net
    return {
        "mode": "APPROVAL_REQUIRED",
        "source": "FAIL_SAFE"
    }
