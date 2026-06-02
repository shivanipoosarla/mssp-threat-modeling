# Detection Engineering Notes

This project turns the Cipher Shield MSSP threat model into SOC-oriented detection artifacts. The detection rules are intentionally vendor-neutral: they describe required telemetry, alert fields, triage questions, false-positive considerations, and playbook mapping without pretending to be production-ready SIEM content.

## Detection Philosophy

The detections are built around three practical ideas:

1. **Risk before syntax:** Each detection maps to a business-impacting attack path rather than existing as a standalone rule.
2. **Telemetry accountability:** Each rule identifies the log sources and alert fields needed to investigate the behavior.
3. **Operational response:** Each rule points to a response playbook and triage path.

## Detection Rules Added

| Rule | Title | Severity | Primary Purpose |
|---|---|---|---|
| DET-001 | Impossible Travel or Unusual Privileged Login | High | Detect likely credential compromise before client console access. |
| DET-002 | Cross-Zone Remote Service Access | High | Detect lateral movement across MSSP/client support zones. |
| DET-003 | Backup Deletion or Recovery Tampering | Critical | Protect recovery capability during ransomware scenarios. |
| DET-004 | Exploit Attempt Against Unpatched Exposed Service | High | Tie vulnerability management to live exploit telemetry. |
| DET-005 | SOAR Playbook Disabled or Alert Pipeline Degraded | High | Detect loss of incident-response automation. |
| DET-006 | Unusual Outbound Transfer of Sensitive Data | High | Detect likely data exposure and policy violations. |
| DET-007 | Endpoint Without Active EDR Telemetry | Medium | Identify endpoint visibility gaps. |
| DET-008 | UEBA Enrichment Failure or Identity Context Gap | Medium | Identify analytics-quality gaps that weaken detection. |

## Scope

These are prototype detection specifications for a GitHub portfolio project. They are not turnkey Sigma, Splunk, Sentinel, or XSIAM rules. They can be converted into vendor-specific syntax once telemetry schemas are known.
