# PB-007 EDR Coverage Restoration

## Trigger
Use this playbook when a critical host, analyst workstation, or client-facing system stops sending EDR telemetry or lacks expected coverage.

## Objectives
- Restore endpoint visibility.
- Determine whether telemetry loss is administrative or adversarial.
- Reduce blind spots in incident detection.

## Response Steps
1. Validate asset ownership, criticality, and current network activity.
2. Check whether the host is decommissioned, offline, rebuilt, or unmanaged.
3. Review agent health, policy assignment, and recent uninstall/disable events.
4. Reinstall or restart the EDR agent if approved.
5. Escalate if telemetry loss coincides with suspicious process, network, or authentication events.

## Closure Criteria
- EDR telemetry is restored or exception is documented.
- Coverage gap is tracked in asset inventory.
- Related detections are re-evaluated for missed activity.
