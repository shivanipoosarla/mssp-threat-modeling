# Architecture Notes

The simulated MSSP architecture separates core operational capabilities into security zones:

- Analyst workstations and SOC access layer
- Identity and privileged access management
- SIEM and log-ingestion layer
- EDR and endpoint telemetry layer
- SOAR automation layer
- Backup and recovery layer
- Client-facing management connectors
- Reporting and compliance layer

## Architecture risks emphasized

- Weak IAM can expose many downstream systems.
- Poor segmentation can allow lateral movement from analyst endpoints to shared services.
- SOAR and backup systems require high availability and privileged-access protection.
- UEBA and EDR value depends on telemetry coverage and enrichment quality.
