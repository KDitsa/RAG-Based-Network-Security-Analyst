# ATT&CK technique reference examples
source: MITRE ATT&CK concept summary for demonstration
version: 1.0
reviewed: 2026-01-01

## T1110 — Brute Force
Adversaries may attempt to gain access to accounts by guessing passwords or using password lists. Repeated authentication failures may be relevant evidence. Correlate by account, source, time window and authentication outcome. Failed logins alone do not establish a successful intrusion.

## T1078 — Valid Accounts
Adversaries may use legitimate credentials to access systems. An unusual successful login after repeated failures can warrant investigation. Validate identity, MFA, device posture, geolocation and account activity.

## T1068 — Exploitation for Privilege Escalation
Adversaries may exploit software vulnerabilities to elevate privileges. A privilege escalation event is a behavioral clue; inspect endpoint telemetry, process ancestry, vulnerability exposure and change records before mapping it to this technique.
