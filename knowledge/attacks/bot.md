# Bot

Category: Bot
Severity (suggested): Critical
Captured: Friday 7 July (morning) 2017
Tool used: Ares

## What it is
A compromised host talks to a command-and-control server to receive instructions and send data.

## MITRE ATT&CK (analyst mapping)
- T1071.001 Application Layer Protocol: Web Protocols
- T1105 Ingress Tool Transfer

## Typical flow-level signs
These are general tendencies, not detection rules. Verify with tools/build_profiles.py.
- Repeated, periodic small flows
- Internal host contacting an unusual server (Ares used port 8080 in this capture)

## Can be confused with
Software update checks, telemetry, health polling

## Triage
- Identify the internal host and process making the connections
- Check how regular the intervals are
- Check the destination reputation

## Containment
- Isolate the host
- Block the command server
- Preserve memory and disk before rebuilding

## Prevention
- Egress filtering
- Endpoint detection
- Patching
