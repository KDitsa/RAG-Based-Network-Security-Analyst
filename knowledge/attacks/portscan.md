# PortScan

Category: PortScan
Severity (suggested): Medium
Captured: Friday 7 July (afternoon) 2017
Tool used: Nmap

## What it is
Reconnaissance that probes many ports to find open services.

## MITRE ATT&CK (analyst mapping)
- T1046 Network Service Discovery
- T1595 Active Scanning

## Typical flow-level signs
These are general tendencies, not detection rules. Verify with tools/build_profiles.py.
- Many different Destination Port values from one source
- Very short flows
- One or very few packets with little or no payload

## Can be confused with
Vulnerability scanners and monitoring tools run by your own team

## Triage
- Confirm whether the source is an authorised scanner
- List ports that answered
- Watch the source for follow-up exploitation

## Containment
- Block an unauthorised external source; investigate the host if the source is internal

## Prevention
- Close unused ports
- Network segmentation
- Scan alerting thresholds
