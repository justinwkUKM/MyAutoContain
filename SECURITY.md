# Security Policy

## Scope & Defensive-Only Intent

**MyAutoContain** is a defensive security engineering teaching lab designed for disposable local environments (and optional isolated GCP sandboxes) using synthetic telemetry. It is **not** hardened production security software.

- All scenarios, identities, tokens, and decoys in this repository are strictly synthetic and intended for defensive education, architecture practice, and safe containment research.
- Do not deploy the default local lab keys, certificates, or sample configurations into production networks.

## Reporting a Vulnerability

If you discover a security vulnerability in this repository (for example, an unintended command-injection vector in lab scripts, unsafe container defaults, or credential leakage in templates), please report it **privately** rather than opening a public GitHub issue:

1. **Preferred:** Use **GitHub Security Advisories** ("Report a vulnerability" under the repository's **Security** tab).
2. **Email:** Send a concise report to **waqasobeidy@gmail.com** with:
   - Affected file(s) or component
   - Steps to reproduce
   - Impact assessment and any suggested remediation

We will acknowledge receipt and coordinate a fix before public disclosure.
