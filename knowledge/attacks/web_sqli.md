# Web Attack - Sql Injection

Category: Web Attack
Severity (suggested): Critical
Captured: Thursday 6 July (morning) 2017
Tool used: Attack on DVWA

## What it is
Malicious input changes a database query to read or modify data.

## MITRE ATT&CK (analyst mapping)
- T1190 Exploit Public-Facing Application

## Typical flow-level signs
These are general tendencies, not detection rules. Verify with tools/build_profiles.py.
- Destination Port 80
- Evidence is mainly in the request content, which flow features do not contain

## Can be confused with
Normal web requests

## Triage
- Check web and database logs for unusual queries
- Estimate what data was returned

## Containment
- Block the source, disable the vulnerable endpoint, rotate database credentials

## Prevention
- Parameterised queries
- Least-privilege database accounts
- WAF
