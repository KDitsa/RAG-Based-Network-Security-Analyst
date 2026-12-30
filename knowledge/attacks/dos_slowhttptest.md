# DoS Slowhttptest

Category: DoS
Severity (suggested): High
Captured: Wednesday 5 July 2017
Tool used: SlowHTTPTest

## What it is
Slow HTTP attack that sends or reads data very slowly so server resources stay occupied.

## MITRE ATT&CK (analyst mapping)
- T1499.002 Endpoint DoS: Service Exhaustion Flood

## Typical flow-level signs
These are general tendencies, not detection rules. Verify with tools/build_profiles.py.
- Destination Port 80
- Long Flow Duration
- Large inter-arrival gaps
- Low Flow Bytes/s

## Can be confused with
DoS slowloris, clients on a poor network

## Triage
- Check for unusually old open requests
- Compare transfer rate with normal clients

## Containment
- Terminate slow sessions and block the source

## Prevention
- Minimum data-rate and request-timeout settings
- Reverse proxy buffering
