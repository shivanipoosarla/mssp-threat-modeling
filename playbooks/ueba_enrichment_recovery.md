# PB-008 UEBA Enrichment Recovery

## Trigger
Use this playbook when identity, tenant, device, privileged-status, or business-context fields are missing from UEBA events.

## Objectives
- Restore enrichment quality.
- Reduce false positives and missed anomaly detection.
- Protect high-risk detections that depend on context.

## Response Steps
1. Identify the enrichment source and missing fields.
2. Check upstream feed health, schema changes, and parser errors.
3. Determine whether privileged accounts or client tenants are affected.
4. Reprocess affected events where possible.
5. Open a data-quality ticket and attach sample failed events.

## Closure Criteria
- Feed is restored or workaround is in place.
- High-risk detections have required context.
- Data-quality issue is documented with owner and follow-up.
