# 666 IG SECURITY

A small defensive website-audit app for domains the operator owns or is explicitly authorized to test.

## Render settings
- Runtime: Python 3
- Build command: `pip install -r requirements.txt`
- Start command: `gunicorn app:app`
- Root directory: repository root

## Checks
- DNS resolution
- TLS certificate metadata and expiry
- A small set of HTTP security headers
- Connectivity checks for ports 80, 443, 8080 and 8443 only

The app rejects non-public IP destinations, does not follow HTTP redirects, requires an authorization confirmation, and rate-limits repeat checks per domain. It is not a full penetration-testing suite and does not exploit vulnerabilities.
