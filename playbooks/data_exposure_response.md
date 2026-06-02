# PB-006 Data Exposure Response

## Trigger
Use this playbook when DLP, proxy, CASB, DNS, cloud-storage, or UEBA signals suggest unusual outbound movement of sensitive data.

## Objectives
- Determine whether sensitive data left approved channels.
- Stop continued transfer.
- Preserve evidence for legal, privacy, and compliance review.

## Response Steps
1. Identify the data label, source user, device, destination, tenant, and transfer volume.
2. Validate whether the destination is approved and whether encryption was enforced.
3. Temporarily block destination or suspend the identity if transfer appears unauthorized.
4. Correlate with identity anomalies, account discovery, and recent privilege changes.
5. Notify privacy/compliance stakeholders if regulated data may be involved.
6. Document data categories, exposure duration, and containment actions.

## Evidence to Preserve
- DLP events
- Proxy/DNS logs
- Cloud storage audit events
- Identity timeline
- Data classification metadata

## Closure Criteria
- Transfer is contained.
- Business justification is confirmed or incident is escalated.
- Exposure assessment is documented.
