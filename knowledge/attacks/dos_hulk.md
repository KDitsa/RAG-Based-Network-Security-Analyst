# DoS Hulk

Category: DoS
Severity (suggested): High
Captured: Wednesday 5 July 2017
Tool used: HULK

## What it is
Application-layer HTTP flood. Sends many requests with varied URLs and headers to get past caches and exhaust the web server.

## MITRE ATT&CK (analyst mapping)
- T1499.002 Endpoint DoS: Service Exhaustion Flood

## Typical flow-level signs
These are general tendencies, not detection rules. Verify with tools/build_profiles.py.
- Destination Port 80
- Many short flows from one source
- Large backward packet lengths or server resets once the server is stressed

## Can be confused with
DDoS, DoS GoldenEye, a legitimate traffic spike

## Triage
- Check request rate per source IP in web server logs
- Look for randomised query strings and rotating User-Agent values
- Check server CPU, worker and connection usage

## Containment
- Rate-limit or block the offending sources at the firewall, proxy or WAF

## Prevention
- Reverse proxy or CDN with rate limiting
- Per-IP connection limits
