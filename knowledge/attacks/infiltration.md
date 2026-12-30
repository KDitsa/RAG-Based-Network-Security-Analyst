# Infiltration

Category: Infiltration
Severity (suggested): Critical
Captured: Thursday 6 July (afternoon) 2017
Tool used: Malicious file, Metasploit, then Nmap

## What it is
A user opens a malicious file, the host is compromised, and it is then used to explore the internal network.

## MITRE ATT&CK (analyst mapping)
- T1204.002 User Execution: Malicious File
- T1046 Network Service Discovery

## Typical flow-level signs
These are general tendencies, not detection rules. Verify with tools/build_profiles.py.
- Unusual connections from an internal host
- Large or long transfers to an unfamiliar address
- Internal scanning afterwards

## Can be confused with
Backups, cloud sync, legitimate large downloads

## Triage
- Find how the file arrived
- Review processes and persistence on the host
- Check for lateral movement

## Containment
- Isolate the host and reset its credentials

## Prevention
- Email and download filtering
- Application allow-listing
- Segmentation
