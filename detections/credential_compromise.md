# Detection Idea: Credential Compromise in MSSP Operations

## Goal
Detect suspicious use of valid accounts that could expose MSSP administrative consoles or client-management environments.

## Data sources
- Identity provider sign-in logs
- MFA events
- Privileged access management logs
- VPN / ZTNA logs
- SIEM alert history

## Logic
Look for combinations of:
- New geography or impossible travel
- Login outside normal analyst shift window
- Privileged role assignment followed by client-console access
- MFA fatigue patterns or repeated denied MFA prompts
- First-time access to high-risk management systems

## Response
- Force password reset and session revocation
- Require step-up authentication
- Review recent privileged actions
- Notify SOC lead and client account owner if client systems were accessed
