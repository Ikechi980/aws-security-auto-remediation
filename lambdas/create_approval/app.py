"""Creates an approval request in DynamoDB and returns tracking metadata for the workflow."""
import os
import json
import time
import uuid
import boto3

TABLE = os.environ["APPROVAL_TABLE"]

ddb = boto3.resource("dynamodb")
table = ddb.Table(TABLE)

def handler(event, context):
    request_id = str(uuid.uuid4())

    normalize = event.get("normalize", {}).get("Payload", {})
    policy = event.get("policy", {}).get("Payload", {}) if "Payload" in event.get("policy", {}) else event.get("policy", {})

    task_token = event.get("taskToken")
    ttl = int(time.time()) + 3600  # 1 hour expiry

    item = {
        "requestId": request_id,
        "status": "PENDING",
        "taskToken": task_token,
        "ttl": ttl,
        "controlId": normalize.get("controlId"),
        "accountId": normalize.get("accountId"),
        "region": normalize.get("region"),
        "resourceId": normalize.get("resourceId"),
        "violations": normalize.get("violations", []),
        "owner": policy.get("owner"),
        "notify": policy.get("notify")
    }

    table.put_item(Item=item)

    return {
        "requestId": request_id,
        "status": "PENDING",
        "owner": item.get("owner"),
        "notify": item.get("notify")
    }
