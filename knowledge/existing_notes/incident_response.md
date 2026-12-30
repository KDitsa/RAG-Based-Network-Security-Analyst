# Incident response: suspicious authentication and lateral movement
source: Sentinel starter knowledge pack
version: 1.0
reviewed: 2026-01-01

## Authentication triage
Repeated failed logins followed by a successful login from the same source or account can indicate password guessing or credential stuffing. This pattern is not conclusive by itself. Confirm the account, source address, time window, MFA result, user travel context and identity-provider logs.

## Privilege escalation
A privilege change shortly after an unusual authentication event increases concern. Verify the actor, target account, approval/change ticket and endpoint process lineage. Preserve relevant authentication and audit logs.

## Outbound traffic
Unexpected high-volume outbound transfers or a sudden increase in destination ports can be consistent with data staging, exfiltration or scanning. Compare against host baselines, approved backup jobs and known business services before escalation.

## Response workflow
1. Preserve original logs and timestamps.
2. Identify affected user, host, source and destination.
3. Build a timeline across identity, endpoint and network telemetry.
4. Validate with an independent data source.
5. Follow the organization's incident response and evidence-retention policy.
6. Escalate to the incident commander when evidence supports likely compromise.
