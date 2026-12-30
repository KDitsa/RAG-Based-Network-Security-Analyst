# DDoS

Category: DDoS
Severity (suggested): Critical
Captured: Friday 7 July (afternoon) 2017
Tool used: LOIC

## What it is
Several attacking machines flood one victim at the same time to exhaust its bandwidth or services.

## MITRE ATT&CK (analyst mapping)
- T1498.001 Network DoS: Direct Network Flood

## Typical flow-level signs
These are general tendencies, not detection rules. Verify with tools/build_profiles.py.
- Destination Port 80
- Several sources targeting one destination
- Sharp rise in flows per second

## Can be confused with
DoS Hulk, flash crowd

## Triage
- Count distinct sources hitting the victim
- Check link utilisation and service health

## Containment
- Ask the upstream provider or a scrubbing service to filter
- Apply rate limits and temporary blocks

## Prevention
- DDoS protection or CDN
- A written escalation plan with the provider
