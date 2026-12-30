# Web Attack - XSS

Category: Web Attack
Severity (suggested): High
Captured: Thursday 6 July (morning) 2017
Tool used: Scripted attack on DVWA

## What it is
Injects script into a web page so that it runs in other users' browsers.

## MITRE ATT&CK (analyst mapping)
- T1059.007 JavaScript
- T1189 Drive-by Compromise

## Typical flow-level signs
These are general tendencies, not detection rules. Verify with tools/build_profiles.py.
- Destination Port 80
- Evidence is mainly in the request content, which flow features do not contain

## Can be confused with
Web brute force, normal form posts

## Triage
- Search web logs for script tags and event handlers
- Check whether the payload was stored

## Containment
- Remove stored payloads, invalidate sessions, patch the page

## Prevention
- Output encoding
- Content Security Policy
- HttpOnly cookies
