# Web Attack - Brute Force

Category: Web Attack
Severity (suggested): High
Captured: Thursday 6 July (morning) 2017
Tool used: Scripted attack on DVWA

## What it is
Repeated login attempts against a web application.

## MITRE ATT&CK (analyst mapping)
- T1110 Brute Force

## Typical flow-level signs
These are general tendencies, not detection rules. Verify with tools/build_profiles.py.
- Destination Port 80
- Many similar requests to a login page

## Can be confused with
Users mistyping passwords, other web attacks

## Triage
- Count failed logins per account and source
- Check for a later success

## Containment
- Block the source, reset affected accounts

## Prevention
- MFA
- Login rate limiting
