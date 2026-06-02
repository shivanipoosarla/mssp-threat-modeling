# MSSP Threat Modeling Lab

A portfolio-ready threat-modeling and detection-engineering lab for a fictitious managed security service provider, **Cipher Shield Security**.

This project turns an academic MSSP threat-modeling assignment into structured security artifacts: vulnerability register, consequence threads, controls, MITRE ATT&CK-style mappings, attack paths, detection rules, SOC triage guidance, response playbooks, Mermaid diagrams, and generated Markdown/JSON reports.

![MSSP Threat Modeling Lab](docs/assets/mssp_social_preview.png)

## Why this project exists

MSSPs concentrate risk because they monitor and support many client environments. Weak access controls, poor segmentation, backup access gaps, missing EDR visibility, weak UEBA enrichment, or SOAR downtime can become multi-client security events.

This repo shows how a security team can translate enterprise weaknesses into operational outputs that a SOC can use: detections, triage questions, playbooks, and attack-path narratives.

## What this project demonstrates

- Threat modeling for a multi-client MSSP environment
- Consequence-thread analysis for enterprise vulnerabilities
- Risk register generation from structured CSV inputs
- MITRE ATT&CK-style mapping for detection opportunities
- Attack-path modeling and Mermaid diagram generation
- Vendor-neutral detection engineering specifications
- SOC triage matrix and use-case mapping
- Response playbooks for high-impact scenarios
- Markdown and JSON report generation
- Unit tests and GitHub Actions workflow

## Quick start

```bash
python -m pip install -r requirements.txt
make demo
```

Or run directly:

```bash
PYTHONPATH=src python -m mssp_threat_model --outdir reports --diagram-dir diagrams/generated
```

Expected output:

```text
Generated MSSP threat-model report for 10 vulnerabilities, 6 attack paths, 8 detection rules, and 8 High/Critical risks.
```

Run checks:

```bash
make check
```

## Project structure

```text
data/        CSV inputs for vulnerabilities, controls, attack paths, detections, and triage
detections/  Vendor-neutral detection specifications
diagrams/    Mermaid architecture and generated attack-path diagrams
docs/        Architecture, project status, MITRE mapping, upload guide, and resume snippets
playbooks/   SOC response playbooks
reports/     Generated Markdown and JSON outputs
src/         Python report generator
tests/       Unit tests
```

## Example output

The generator creates:

```text
reports/mssp_threat_model_report.md
reports/mssp_threat_model_report.json
diagrams/generated/*_attack_path.mmd
```

The report links each vulnerability to:

```text
risk score
risk band
consequence thread
direct and indirect consequences
MITRE ATT&CK-style mapping
mapped controls
related detection rules
```

## Detection engineering scope

The detection files are intentionally vendor-neutral. They describe required log sources, alert fields, logic, triage questions, false-positive notes, and response playbook mapping.

They are **not** production-ready Splunk, Sentinel, Sigma, QRadar, XSIAM, or Suricata rules. They are structured detection specifications that can be translated into platform-specific rules.

## Important scope note

This is a defensive portfolio project. It does not contain exploit code, malware, offensive tooling, real customer data, or proprietary MSSP information. All scenarios are simulated and educational.

## Resume wording

```text
Enterprise MSSP Threat Modeling Lab | Threat Modeling, Detection Engineering, SIEM/SOAR, MITRE ATT&CK | GitHub
- Built a structured MSSP threat-modeling lab that maps vulnerabilities to consequence threads, attack paths, controls, detection rules, SOC triage guidance, and response playbooks.
```

## License

MIT License.
