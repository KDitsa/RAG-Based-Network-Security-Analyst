# DoS GoldenEye

Category: DoS
Severity (suggested): High
Captured: Wednesday 5 July 2017
Tool used: GoldenEye

## What it is
HTTP flood that holds connections open with Keep-Alive and cache-bypassing headers.

## MITRE ATT&CK (analyst mapping)
- T1499.002 Endpoint DoS: Service Exhaustion Flood

## Typical flow-level signs
These are general tendencies, not detection rules. Verify with tools/build_profiles.py.
- Destination Port 80
- Repeated requests on persistent connections
- Longer flows with irregular inter-arrival times

## Can be confused with
DoS Hulk, DoS slowloris

## Triage
- Count concurrent connections per source
- Inspect request headers for randomisation

## Containment
- Block sources and reduce the keep-alive timeout

## Prevention
- Connection and request limits per client
- WAF rules
