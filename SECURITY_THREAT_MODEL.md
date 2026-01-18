## Security Threat Model

### Purpose

This document defines the threat model for the AWS Security Auto-Remediation Platform.  
Because this system can enforce changes across an entire AWS Organization, the automation itself is treated as a high-risk security asset. The design prioritizes containment of blast radius, prevention of privilege escalation, and safe failure behavior.

### System Scope

**In scope**
- AWS Organizations management account
- Organization EventBridge bus
- Step Functions decision workflow
- DynamoDB remediation policy table
- Remediation Lambda functions
- Cross-account IAM roles

**Out of scope**
- Application-level remediation
- Endpoint or host security
- Manual remediation workflows

### Trust Boundaries

**Member Accounts**
- Generate security findings only
- No remediation permissions
- No write access to centralized policy or workflows

**Management Account**
- Owns decision and enforcement logic
- Performs all cross-account remediation
- Enforces environment-aware controls

### Key Assets

- Remediation IAM roles
- Policy definitions stored in DynamoDB
- Step Functions state machine
- EventBridge organization bus
- CloudWatch logs and audit trails

### Threat Analysis (STRIDE)

**Spoofing**

**Threat**  
A malicious actor attempts to inject or spoof security events.

**Mitigations**
- EventBridge bus restricted to AWS Organization accounts
- Event patterns validate source and detail type
- Normalization Lambda validates required fields

**Tampering**

**Threat**  
Unauthorized modification of remediation policies.

**Mitigations**
- DynamoDB policy table write access restricted to admin principals
- No remediation Lambda can modify policy entries
- Policy evaluation separated from execution logic

**Repudiation**

**Threat**  
Actions occur without traceability or auditability.

**Mitigations**
- CloudWatch logs for all Lambda executions
- Step Functions execution history retained
- SNS notifications for detection and remediation outcomes

**Information Disclosure**

**Threat**  
Sensitive data is exposed across accounts.

**Mitigations**
- No sensitive payloads stored in events
- Minimal data passed between steps
- No secrets embedded in remediation logic

**Denial of Service**

**Threat**  
Runaway automation causes repeated or unstable remediation.

**Mitigations**
- Idempotent remediation logic
- Resource state validation before enforcement
- No infinite retries without state checks

**Elevation of Privilege**

**Threat**  
Automation is abused to gain broader AWS permissions.

**Mitigations**
- Cross-account roles scoped to control-specific actions
- No wildcard permissions
- No ability to modify IAM roles or policies
- Centralized assume-role initiated only from management account

### Failure Scenarios

**Remediation Failure**
- Failure logged
- Notification sent
- No automatic retries without validation

**Production Approval Timeout**
- Enforcement expires if approval not granted
- No silent execution

### Security Design Principles

- Least privilege
- Centralized enforcement
- Explicit trust boundaries
- Policy as data
- Fail-safe defaults

### Non-Goals

This system intentionally avoids:
- Local remediation inside member accounts
- Self-mutating automation
- Broad administrative permissions

### Why This Matters

This threat model demonstrates that the system was designed with the understanding that security automation increases organizational blast radius and must be treated with the same rigor as production infrastructure.
