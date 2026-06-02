# SOC Alert Triage Matrix

The triage matrix defines response expectations for alert severity levels in the fictitious Cipher Shield MSSP environment.

| Severity | Initial SLA | Owner | Typical Escalation Trigger |
|---|---|---|---|
| Critical | 15 minutes | SOC Lead + Incident Commander | Multi-tenant exposure, backup destruction, active ransomware, confirmed data exfiltration |
| High | 30 minutes | Tier 2 SOC Analyst | Privileged account involved, client console access, lateral movement, failed containment |
| Medium | 4 hours | Tier 1 SOC Analyst | Repeated occurrence, coverage gap on critical asset, correlated high-severity signal |
| Low | 1 business day | Queue Owner | Pattern repeats or maps to a high-priority attack path |

## Required Triage Context

Analysts should attach enough evidence to answer:

- Who or what triggered the alert?
- Which tenant, system, identity, or control plane is affected?
- Is there a change ticket or approved maintenance window?
- What attack path does the alert support or interrupt?
- What is the current containment state?

## Escalation Principle

Escalate based on blast radius and control-plane risk. In an MSSP, one compromised identity or automation failure can create multi-client impact, so tenant scope matters as much as technical severity.
