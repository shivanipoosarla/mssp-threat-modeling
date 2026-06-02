# PB-002 Lateral Movement Containment

## Trigger
Use this playbook when cross-zone remote service access, tool transfer, or suspicious administrative movement is detected between MSSP, management, and client support zones.

## Objectives
- Contain the compromised source host or identity.
- Prevent cross-client blast-radius expansion.
- Preserve evidence for tenant-impact analysis.

## Response Steps
1. Validate the source host, destination zone, user identity, protocol, and business justification.
2. Check whether the path used an approved bastion or jump host.
3. Isolate the endpoint if the source host is not expected to initiate the connection.
4. Disable or rotate credentials if the same user appears in related remote sessions.
5. Query firewall, EDR, and network-flow logs for additional destination hosts.
6. Notify the SOC lead if more than one client tenant or management segment is involved.

## Evidence to Preserve
- Firewall sessions
- EDR process tree
- Authentication events
- Bastion logs
- File transfer hashes

## Closure Criteria
- Unauthorized sessions are terminated.
- Source identity and host are contained or cleared.
- Affected tenant scope is documented.
- Detection tuning or segmentation improvement is filed.
