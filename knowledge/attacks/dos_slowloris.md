# DoS slowloris

Category: DoS
Severity (suggested): High
Captured: Wednesday 5 July 2017
Tool used: Slowloris

## What it is
Opens many connections and sends HTTP headers very slowly and never completes them, using up the server's connection slots.

## MITRE ATT&CK (analyst mapping)
- T1499.002 Endpoint DoS: Service Exhaustion Flood

## Typical flow-level signs
These are general tendencies, not detection rules. Verify with tools/build_profiles.py.
- Destination Port 80
- Long Flow Duration
- Large Flow IAT and Idle values
- Very little data

## Can be confused with
DoS Slowhttptest, idle legitimate connections

## Triage
- List connections stuck waiting for complete headers
- Group them by source IP

## Containment
- Drop the slow connections and block the source

## Prevention
- Header read timeouts (e.g. Apache mod_reqtimeout)
- Buffering reverse proxy in front of the server
