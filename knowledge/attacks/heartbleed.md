# Heartbleed

Category: DoS
Severity (suggested): Critical
Captured: Wednesday 5 July 2017
Tool used: Heartleech

## What it is
Exploits CVE-2014-0160 in OpenSSL 1.0.1 to 1.0.1f: a bad TLS heartbeat request makes the server return memory contents, possibly keys and passwords.

## MITRE ATT&CK (analyst mapping)
- T1190 Exploit Public-Facing Application

## Typical flow-level signs
These are general tendencies, not detection rules. Verify with tools/build_profiles.py.
- Destination Port 444 in this capture
- Very long flow
- Very large backward byte volume

## Can be confused with
Large legitimate TLS downloads

## Triage
- Check the server's OpenSSL version
- Review IDS alerts for malformed heartbeats

## Containment
- Upgrade OpenSSL (fixed in 1.0.1g), restart services, then reissue certificates and rotate keys and passwords

## Prevention
- Patch management
