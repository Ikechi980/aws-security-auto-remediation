
## aws-security-auto-remediator
# aws-security-auto-remediator

![Terraform](https://img.shields.io/badge/IaC-Terraform-blue)
![AWS](https://img.shields.io/badge/Cloud-AWS-orange)
![Status](https://img.shields.io/badge/Status-Stable-success)


Centralized AWS Organizations security auto-remediation platform that detects high-risk configuration changes and security findings across member accounts and remediates them from a single management account.

This project demonstrates enterprise security engineering practices including centralized enforcement, least-privilege cross-account access, policy-as-data, environment-aware controls, and automated response.

---

## Architecture Summary

- **Detection**: CloudTrail, GuardDuty, Security Hub, and Access Analyzer findings generated in member accounts
- **Routing**: Member accounts forward events to an AWS Organizations EventBridge bus in the management account
- **Normalization**: A centralized Lambda function normalizes disparate event formats into control-specific payloads
- **Policy**: DynamoDB stores remediation policies at the organization and optional account scope
- **Decision**: Step Functions selects `ENFORCE` or `APPROVAL_REQUIRED` based on environment context
- **Remediation**: Management account Lambdas assume constrained IAM roles in member accounts to execute fixes
- **Notifications**: SNS publishes structured JSON messages for detections and outcomes

![alt text](<AWS security automation architecture diagram.png>)
---

## Key Features

- Organization-wide detection with centralized remediation
- Policy-as-data in DynamoDB with org and account overrides
- Environment-aware decisions (prod vs non-prod)
- Automated remediation with approval gate for prod
- Structured SNS notifications for detections and outcomes

---

## Project Structure

```
aws-security-auto-remediator/
├── README.md
├── buildspec.yaml                          # CodeBuild pipeline spec
├── infra/
│   └── management/
│       ├── approvals_dynamodb.tf              # Approval request table
│       ├── backend.tf                         # Terraform backend config
│       ├── data.tf                            # Org/account data sources
│       ├── dev.tfvars                         # Example variables
│       ├── dynamodb.tf                        # RemediationPolicy table + items
│       ├── eventbridge_bus.tf                 # Org bus + routing rules
│       ├── iam.tf                             # IAM roles and policies
│       ├── lambda_dry_run_sg.tf               # Dry-run approval handler
│       ├── lambda_format_notification.tf      # SNS message formatter
│       ├── lambda_lookup_policy.tf            # Policy lookup Lambda
│       ├── lambda_normalize.tf                # Normalize Lambda
│       ├── lambda_remediate_iam_access_key.tf # IAM key remediation
│       ├── lambda_remediate_iam_role_overpermissive.tf
│       ├── lambda_remediate_s3.tf             # S3 BPA remediation
│       ├── lambda_remediate_sg.tf             # SG remediation
│       ├── provider.tf                        # Providers and aliases
│       ├── sns.tf                             # SNS topic + subscription
│       ├── stepfunction.tf                    # State machine
│       ├── variables.tf                       # Input variables
│       └── versions.tf                        # Provider versions
├── lambdas/
│   ├── approval_callback/                     # Approval callback handler
│   ├── create_approval/                       # Approval record creation
│   ├── dry_run_sg/                            # Approval-stage dry run
│   ├── format_notification/                   # SNS message formatter
│   ├── lookup_policy/                         # Policy lookup Lambda
│   ├── normalize/                             # Event normalization
│   ├── remediate_iam_access_key/              # Disable access key
│   ├── remediate_iam_role_overpermissive/     # Detach role policies
│   ├── remediate_s3_bpa/                      # Re-enable S3 BPA
│   └── remediate_sg/                          # Revoke SG ingress
└── AWS security automation architecture diagram.png   # Architecture diagram
```

---

## Security

- Cross-account access is limited to a dedicated remediation role in member accounts
- No long-lived credentials stored in the management account
- Production accounts require approval before remediation
- Default fail-safe is approval if policy or account metadata is missing

---

## Threat Model

This system treats security automation itself as a high-risk asset due to its organization-wide blast radius.

Key design decisions include centralized enforcement from the management account, strict trust boundaries between detection and remediation, least-privilege cross-account roles, and environment-aware gating for production enforcement.

A full threat model, including STRIDE analysis, is documented here:  
[SECURITY_THREAT_MODEL.md](./SECURITY_THREAT_MODEL.md)

---

## Monitoring

- SNS notifications for detection and outcome events
- Step Functions execution history for end-to-end audit
- CloudWatch Logs for Lambda and Step Function runtime visibility

---

## Cross-Account Model

- Member accounts host a single remediation execution role.
- Management Lambdas assume that role to perform remediations.
- No remediation logic or credentials live in member accounts.

---

## Controls Summary Table

| Control ID | Signal | Remediation | Prod Behavior |
| --- | --- | --- | --- |
| SG_OPEN_WORLD | CloudTrail `AuthorizeSecurityGroupIngress` | Revoke offending ingress rules | Approval required |
| S3_BPA_DISABLED | CloudTrail `PutBucketPublicAccessBlock`, `DeletePublicAccessBlock` | Re-enable BPA at bucket/account | Approval required |
| IAM_ACCESS_KEY_COMPROMISED | GuardDuty / Security Hub finding | Disable access key | Approval required |
| IAM_ROLE_OVERPERMISSIVE | Access Analyzer + CloudTrail policy events | Detach role policies | Approval required |

---

## Controls

### 1) SG_OPEN_WORLD

Detects inbound security group rules opened to the world on sensitive ports.

- **Detection**: CloudTrail `AuthorizeSecurityGroupIngress`
- **Remediation**: Remove offending ingress rules

---

### 2) S3_BPA_DISABLED

Detects S3 Block Public Access being disabled at the bucket level.

- **Detection**: CloudTrail `PutBucketPublicAccessBlock` and `DeletePublicAccessBlock`
- **Remediation**: Re-enable Block Public Access at the bucket level, or account level if `resourceId=account`

---

### 3) IAM_ACCESS_KEY_COMPROMISED

Detects compromised IAM access keys reported by security services.

- **Detection**:
  - GuardDuty finding `CredentialAccess:IAMUser/CompromisedCredentials`
  - Security Hub finding type `TTPs/CompromisedCredentials`
- **Remediation**: Disable the affected access key in the member account

---

### 4) IAM_ROLE_OVERPERMISSIVE

Detects IAM roles with overly permissive policies or public or external trust relationships.

- **Detection**:
  - Access Analyzer `ExternalAccess` findings
  - CloudTrail `PutRolePolicy` and `UpdateAssumeRolePolicy` events containing wildcard actions, resources, or trust principals
- **Remediation**: Detach all managed policies and delete all inline policies on the role (non-production only)

---

## Policy Model

Policies are stored in DynamoDB table `RemediationPolicy` using a hierarchical override model.

**Primary keys**
- `pk`: `ORG#<org_id>` or `ACCOUNT#<account_id>`
- `sk`: `CONTROL#<control_id>`

**Fields**
- `mode`: default fallback enforcement mode
- `mode_nonprod`: enforcement behavior for non-production accounts
- `mode_prod`: enforcement behavior for production accounts
- `owner`, `notify`: metadata for ownership and downstream integrations

Account-level policies override organization-level policies.

---

## Environment Selection

Accounts tagged with `Environment=prod` are treated as production.  
All other accounts are considered non-production by default.

This enables automatic remediation in non-production while enforcing approval-gated remediation in production.

---

## Approval Workflow Summary

- Normalize incoming event.
- Lookup policy in DynamoDB.
- If `APPROVAL_REQUIRED`, publish detection, send approval notification, and stop.
- If `ENFORCE`, execute remediation and publish outcome.

---

## Notifications (SNS)

SNS publishes structured JSON messages at two stages:

- **DETECTED**: emitted immediately when a control is triggered
- **OUTCOME**: emitted after remediation or approval decision

### Example DETECTED payload

```json
{
  "Stage": "DETECTED",
  "ControlId": "S3_BPA_DISABLED",
  "AccountId": "1234567890",
  "Region": "us-east-1",
  "ResourceId": "bucket:example-bucket",
  "ActorArn": "arn:aws:sts::176773471920:assumed-role/ExampleRole/ExampleUser",
  "EventTime": "2026-01-15T00:43:27Z",
  "EventName": "PutBucketPublicAccessBlock",
  "Violations": [
    "BlockPublicAcls=false",
    "IgnorePublicAcls=false",
    "BlockPublicPolicy=false",
    "RestrictPublicBuckets=false"
  ],
  "FindingType": null
} 
```

### Example OUTCOME payload

```json
{
  "Stage": "OUTCOME",
  "ControlId": "S3_BPA_DISABLED",
  "AccountId": "1234567890",
  "Region": "us-east-1",
  "ResourceId": "bucket:example-bucket",
  "ActorArn": "arn:aws:sts::176773471920:assumed-role/ExampleRole/ExampleUser",
  "Status": "REMEDIATED",
  "PolicyMode": "ENFORCE",
  "Remediation": {
    "status": "REMEDIATED",
    "scope": "bucket",
    "bucket": "example-bucket"
  }
}
```

---

## Deployment

Terraform configuration lives under `infra/management`.

1. Configure variables in `infra/management/dev.tfvars`
2. Initialize Terraform

   ```bash
   terraform init
   ```
3. Validate configuration

   ```bash
   terraform validate
   ```
4. Review execution plan

   ```bash
   terraform plan -var-file=dev.tfvars
   ```
5. Apply infrastructure

   ```bash
   terraform apply -var-file=dev.tfvars
   ```
6. Confirm the SNS email subscription

CodeBuild deployments use `buildspec.yaml` at the repo root.

---

## Testing

This section documents how each control was manually tested to validate detection, routing, normalization, policy evaluation, and remediation.  
All tests were performed after deploying the full platform using `terraform apply`.

### 1) SG_OPEN_WORLD – Security Group Open to the World

**How tested**
- Logged into a member account (tagged as non-prod)
- Created a new security group allowing inbound SSH (port 22) from `0.0.0.0/0`

**Expected behavior**
- Event triggered via CloudTrail `AuthorizeSecurityGroupIngress`
- Forwarded to org-level EventBridge
- Step Function invoked remediation
- Non-prod: ingress rule revoked within ~2 seconds
- Prod: remediation paused and approval requested

### 2) S3_BPA_DISABLED – Block Public Access Disabled

**How tested**
- Opened S3 console in a member account
- Disabled Block Public Access on a test bucket

**Expected behavior**
- Event triggered via `PutBucketPublicAccessBlock`
- Non-prod: remediation Lambda re-enabled BPA flags
- Prod: remediation paused pending approval

### 3) IAM_ROLE_OVERPERMISSIVE – Wildcard Policy Attachment

**How tested**
```
aws iam put-role-policy \
  --role-name DemoWildcardRole \
  --policy-name DemoWildcardPolicy \
  --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'
```

**Expected behavior**
- CloudTrail `PutRolePolicy` triggered
- Step Function classified as `IAM_ROLE_OVERPERMISSIVE`
- Non-prod: inline policy deleted automatically
- Prod: approval required before detachment

### 4) IAM_ACCESS_KEY_COMPROMISED – Simulated GuardDuty Finding

**How tested**
```
aws guardduty list-detectors
aws guardduty create-sample-findings \
  --detector-id <member_detector_id> \
  --finding-types CredentialAccess:IAMUser/CompromisedCredentials
```

**Expected behavior**
- GuardDuty finding published to Security Hub
- Security Hub sent event to org EventBridge
- Step Function processed and triggered access key disablement in non-prod
- Prod: key disablement paused pending approval

This validated the full end-to-end flow:
- Member → org bus routing
- Normalization and policy lookup
- Environment-aware branching (`ENFORCE` vs `APPROVAL_REQUIRED`)
- Scoped cross-account remediation

### Testing Summary

| Control ID | Trigger Action | Test Method | Result (Non-Prod) | Result (Prod) |
| --- | --- | --- | --- | --- |
| SG_OPEN_WORLD | `AuthorizeSecurityGroupIngress` with `0.0.0.0/0` | Created SG with SSH open to world | Ingress rule revoked automatically | Approval required |
| S3_BPA_DISABLED | `PutBucketPublicAccessBlock` / `DeletePublicAccessBlock` | Disabled BPA on test bucket | BPA flags re-enabled | Approval required |
| IAM_ROLE_OVERPERMISSIVE | `PutRolePolicy` with `Action:*` + `Resource:*` | Attached inline policy via CLI | Policy deleted automatically | Approval required |
| IAM_ACCESS_KEY_COMPROMISED | GuardDuty finding `CredentialAccess:IAMUser/CompromisedCredentials` | Created sample finding via CLI | Access key disabled | Approval required |

---

## Future Roadmap

The platform is built to scale with additional org-wide, event-driven controls using the same flow: Normalize → Policy Lookup → Decide → Enforce.

Planned controls:
- RDS_PUBLICLY_ACCESSIBLE — detect and disable RDS instances with `PubliclyAccessible=true`
- KMS_KEY_ROTATION_DISABLED — enforce KMS automatic key rotation
- LAMBDA_URL_PUBLIC_ACCESS — detect unauthenticated Lambda Function URLs
- EBS_VOLUME_UNENCRYPTED — flag unencrypted EBS volumes at creation
- CLOUDTRAIL_STOPPED — restart or alert on stopped/deleted trails
- SECURITY_HUB_DISABLED — re-enable Security Hub if turned off

Each control will respect prod/non-prod policy enforcement and use least-privilege remediation roles.
