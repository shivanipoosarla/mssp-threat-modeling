# PB-005 SOAR Failover and Manual Triage

## Trigger
Use this playbook when a production SOAR playbook, connector, credential, or alert-forwarding path is disabled, failing, or causing alert queues to stall.

## Objectives
- Maintain incident-response continuity during SOAR degradation.
- Prevent alert loss or delayed triage.
- Restore automation safely.

## Response Steps
1. Identify the affected connector, playbook, tenant, and alert queue.
2. Check whether a planned change or maintenance window exists.
3. Start manual triage for the affected alert types.
4. Validate connector credentials, API limits, network reachability, and recent configuration changes.
5. Restore or roll back the connector/playbook under change control.
6. Reprocess missed alerts or queue backlog.

## Evidence to Preserve
- SOAR audit logs
- Connector error logs
- Queue-depth metrics
- Change records
- Manual triage notes

## Closure Criteria
- Automation is restored or a workaround is documented.
- Missed alerts are reviewed.
- Root cause and preventive tuning are recorded.
