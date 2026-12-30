# FTP-Patator

Category: Brute Force
Severity (suggested): High
Captured: Tuesday 4 July 2017
Tool used: Patator

## What it is
Automated password guessing against the FTP service.

## MITRE ATT&CK (analyst mapping)
- T1110.001 Brute Force: Password Guessing

## Typical flow-level signs
These are general tendencies, not detection rules. Verify with tools/build_profiles.py.
- Destination Port 21
- Many similar short sessions from one source
- Regular packet counts and sizes

## Can be confused with
Misconfigured scripts retrying with a stale password

## Triage
- Check FTP logs for repeated failures
- Look for a success after the failures

## Containment
- Block the source
- Reset credentials of any account that succeeded

## Prevention
- Key-based login or MFA where possible
- fail2ban or account lockout
- Replace plain FTP with SFTP or FTPS
