# Detection Idea: Lateral Movement Across MSSP Zones

## Goal
Detect unauthorized movement between analyst workstations, management services, monitoring infrastructure, backup systems, and client-support zones.

## Data sources
- Firewall and segmentation logs
- EDR process/network telemetry
- Authentication logs
- Asset inventory
- DNS and proxy logs

## Logic
Look for:
- Remote service access from analyst workstations to restricted infrastructure
- New administrative protocol usage between zones
- Tool transfer to shared service hosts
- Authentication to multiple client-related systems in a short window
- Access paths not present in approved management flows

## Response
- Isolate the suspicious endpoint
- Disable suspect credentials
- Block cross-zone traffic path
- Preserve endpoint and network evidence
- Start client exposure assessment if shared services were touched
