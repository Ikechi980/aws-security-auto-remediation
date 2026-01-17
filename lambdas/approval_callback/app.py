"""Handles approval callbacks by updating DynamoDB and resuming Step Functions with the task token."""
import os
import json
import boto3

TABLE = os.environ["APPROVAL_TABLE"]

ddb = boto3.resource("dynamodb")
table = ddb.Table(TABLE)

sfn = boto3.client("stepfunctions")

def handler(event, context):
    request_id = event.get("requestId")
    decision = event.get("decision")  # APPROVE or DENY

    if not request_id or decision not in ("APPROVE", "DENY"):
        return {"error": "requestId and decision required"}

    resp = table.get_item(Key={"requestId": request_id})
    item = resp.get("Item")
    if not item:
        return {"error": "request not found"}

    token = item["taskToken"]

    if decision == "APPROVE":
        sfn.send_task_success(
            taskToken=token,
            output=json.dumps({"approved": True, "requestId": request_id})
        )
        table.update_item(
            Key={"requestId": request_id},
            UpdateExpression="SET #s = :s",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":s": "APPROVED"}
        )
        return {"ok": True, "status": "APPROVED"}

    sfn.send_task_failure(
        taskToken=token,
        error="Denied",
        cause="Human denied remediation"
    )
    table.update_item(
        Key={"requestId": request_id},
        UpdateExpression="SET #s = :s",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={":s": "DENIED"}
    )
    return {"ok": True, "status": "DENIED"}
