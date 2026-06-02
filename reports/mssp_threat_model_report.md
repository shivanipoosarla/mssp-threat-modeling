# Cipher Shield Security MSSP Threat Model Report

## Executive Summary

Cipher Shield Security is a fictitious MSSP that provides security monitoring, incident response, threat intelligence, and compliance support for small and medium-sized organizations.
This report converts the original academic threat-modeling assignment into a structured, portfolio-ready risk register with consequence threads, mapped controls, MITRE ATT&CK-aligned detection opportunities, attack-path narratives, detection rules, triage guidance, and SOC response artifacts.

- Total vulnerabilities modeled: 10
- High/Critical risks: 8
- Attack paths modeled: 6
- Detection rules modeled: 8
- SOC use cases modeled: 6
- MITRE ATT&CK techniques mapped: 11
- Security domains covered: Assessment, Data Protection, Detection Engineering, Endpoint Detection, Identity, Network, People, Resilience, Security Automation, Vulnerability Management

## Risk Register

| ID | Vulnerability | Domain | Risk Band | Score | Affected Capability |
|---|---|---|---|---:|---|
| V-03 | Weak Access Controls | Identity | Critical | 24 | IAM and privileged access |
| V-05 | Ineffective Patch Management | Vulnerability Management | Critical | 24 | MSSP and managed client systems |
| V-02 | Poor Network Segmentation | Network | High | 22 | Internal and client-facing network zones |
| V-04 | Inadequate Data Encryption | Data Protection | High | 22 | Client data in transit and at rest |
| V-07 | Insufficient EDR Visibility | Endpoint Detection | High | 22 | EDR coverage and endpoint telemetry |
| V-08 | Shared Access Risks in Backup and Recovery | Resilience | High | 22 | Backup and recovery systems |
| V-10 | Single Point of Failure in SOAR | Security Automation | High | 22 | SOAR platform and response workflows |
| V-06 | Inadequate Scope and Superficial Assessments | Assessment | High | 21 | Vulnerability assessments and audits |
| V-01 | Insufficient Security Awareness Training | People | Medium | 18 | Security operations staff |
| V-09 | Poor UEBA Data Enrichment | Detection Engineering | Medium | 16 | UEBA and correlation logic |

## SOC Use Cases

| Use Case | Title | Primary Rule | Objective | Success Metric |
|---|---|---|---|---|
| UC-001 | Detect credential compromise before client console access | DET-001 | Reduce risk of unauthorized client-environment access | Privileged anomalous login triaged within 30 minutes |
| UC-002 | Detect lateral movement across MSSP support zones | DET-002 | Limit cross-client blast radius | Unauthorized cross-zone session blocked or contained |
| UC-003 | Protect backup recovery capability during ransomware events | DET-003 | Preserve recovery options | Backup tampering investigated within 15 minutes |
| UC-004 | Prioritize exposed-service exploitation against overdue patches | DET-004 | Connect vulnerability management with live exploit telemetry | Critical exposed assets remediated or contained |
| UC-005 | Maintain SOAR and alert-pipeline resilience | DET-005 | Prevent automation outage from hiding incidents | Connector/playbook outage detected and manual fallback started |
| UC-006 | Detect sensitive-data movement outside approved channels | DET-006 | Reduce data exposure and regulatory impact | High-risk transfer reviewed before business-day end |

## MITRE ATT&CK Mapping

| Vulnerability | Technique | Tactic | Detection Opportunity |
|---|---|---|---|
| V-03 | T1078 — Valid Accounts | Defense Evasion / Persistence / Initial Access | Detect impossible travel, unusual privileged login time, privilege escalation, and new admin role assignment. |
| V-05 | T1190 — Exploit Public-Facing Application | Initial Access | Correlate vulnerability exposure with exploit attempts against internet-facing services. |
| V-02 | T1021 — Remote Services | Lateral Movement | Detect unusual remote access across management, monitoring, and client zones. |
| V-02 | T1570 — Lateral Tool Transfer | Lateral Movement | Monitor file transfers between administration zones and client support systems. |
| V-04 | T1041 — Exfiltration Over C2 Channel | Exfiltration | Identify unusual outbound data movement and unencrypted sensitive-data transfer patterns. |
| V-07 | T1059 — Command and Scripting Interpreter | Execution | Detect suspicious PowerShell, shell, or script execution where EDR coverage is weak or missing. |
| V-08 | T1486 — Data Encrypted for Impact | Impact | Monitor backup deletion, backup agent tampering, unusual restore failure, and encryption activity. |
| V-10 | T1562 — Impair Defenses | Defense Evasion | Detect SOAR connector failures, playbook disablement, credential changes, and alert pipeline suppression. |
| V-06 | T1595 — Active Scanning | Reconnaissance | Detect external and internal scanning against unmanaged or out-of-scope assets. |
| V-01 | T1566 — Phishing | Initial Access | Monitor suspicious email links, attachment execution, credential submission, and analyst-reported phishing. |
| V-09 | T1087 — Account Discovery | Discovery | Detect anomalous identity enumeration when UEBA correlation is missing context. |

## Attack Paths

### AP-03 — Ransomware impact through backup access weakness

**Priority:** Critical

**Entry vector:** Privileged backup account compromise

**Path:** Credential theft → privileged backup access → backup deletion/corruption → ransomware deployment → failed recovery

**Impacted vulnerabilities:** V-03, V-08

**Business impact:** Extended downtime, failed restoration, operational disruption, and severe client impact

### AP-01 — Credential compromise to client console access

**Priority:** High

**Entry vector:** Phishing or stolen credentials

**Path:** Phishing email → credential theft → valid account login → privilege misuse → client-management console access

**Impacted vulnerabilities:** V-01, V-03

**Business impact:** Unauthorized client access, data exposure, compliance breach, and loss of client trust

### AP-02 — Lateral movement across weakly segmented MSSP zones

**Priority:** High

**Entry vector:** Compromised analyst workstation

**Path:** Endpoint compromise → remote service access → lateral movement → shared monitoring service compromise → multi-client exposure

**Impacted vulnerabilities:** V-02, V-07

**Business impact:** Expanded blast radius, longer dwell time, cross-client incident impact, and difficult containment

### AP-04 — Exploitation of unpatched exposed service

**Priority:** High

**Entry vector:** Known public-facing vulnerability

**Path:** Reconnaissance → exploit unpatched service → malware deployment → data exfiltration or persistence

**Impacted vulnerabilities:** V-05, V-06

**Business impact:** System compromise, regulatory exposure, emergency remediation, and client confidence loss

### AP-06 — Data exposure through weak encryption and outbound transfer

**Priority:** High

**Entry vector:** Unprotected data transfer path

**Path:** Sensitive data handling → weak encryption → suspicious outbound transfer → interception or exfiltration

**Impacted vulnerabilities:** V-04, V-09

**Business impact:** PII exposure, fraud risk, legal exposure, and reputational damage

### AP-05 — Detection failure from UEBA and SOAR weakness

**Priority:** Medium

**Entry vector:** Alert-quality degradation or SOAR outage

**Path:** Poor enrichment → missed anomaly → delayed triage → SOAR workflow failure → prolonged response

**Impacted vulnerabilities:** V-09, V-10

**Business impact:** Higher MTTD/MTTR, analyst overload, missed incidents, and operational risk


## Detection Engineering Rules

### DET-003 — Backup deletion or recovery tampering

**Severity:** Critical

**Related attack paths:** AP-03

**ATT&CK techniques:** T1486, T1078

**Log sources:** Backup platform audit logs, IAM logs, EDR telemetry, storage logs

**Key alert fields:** actor, backup_job, repository, delete_count, restore_status, privilege_level, source_ip, timestamp

**Detection logic:** Alert on unusual backup deletion, retention-policy changes, disabled backup jobs, failed restore attempts, or privileged backup-console access followed by destructive actions.

**Triage questions:**
- Who performed the action? Was there an approved change? Are immutable snapshots intact? Are multiple tenants affected? Is ransomware telemetry present?

**False-positive notes:** Maintenance windows and lifecycle pruning can be noisy. Correlate destructive actions with change records and privileged-login context.

**Recommended playbook:** PB-003 Backup Resilience and Ransomware Response

### DET-001 — Impossible travel or unusual privileged login

**Severity:** High

**Related attack paths:** AP-01

**ATT&CK techniques:** T1078, T1566

**Log sources:** Identity provider logs, VPN logs, PAM logs, client console audit logs

**Key alert fields:** user_id, source_ip, geo_location, auth_method, mfa_result, role, target_console, timestamp

**Detection logic:** Alert when a privileged user authenticates from a new country or impossible-travel location, fails MFA repeatedly, or accesses a client console outside normal support hours.

**Triage questions:**
- Was MFA satisfied? Is this a known travel/VPN pattern? Did the account access multiple client tenants? Was a new role or token created after login?

**False-positive notes:** Travel, VPN exit nodes, emergency maintenance, and shared support accounts can create noise. Tune with approved travel and maintenance windows.

**Recommended playbook:** PB-001 Credential Compromise Response

### DET-002 — Cross-zone remote service access

**Severity:** High

**Related attack paths:** AP-02

**ATT&CK techniques:** T1021, T1570

**Log sources:** Firewall logs, EDR telemetry, Windows event logs, bastion logs, network flow logs

**Key alert fields:** source_host, destination_host, destination_zone, protocol, port, user_id, process_name, file_hash, bytes_out

**Detection logic:** Alert when analyst workstations or monitoring hosts initiate remote service sessions or tool transfers into restricted client or management zones outside approved paths.

**Triage questions:**
- Is the source host authorized for this zone? Was a bastion used? Did file transfer follow the session? Are there matching EDR process events?

**False-positive notes:** Approved admin sessions and vulnerability scans may trigger. Suppress only when routed through approved bastions and ticketed changes.

**Recommended playbook:** PB-002 Lateral Movement Containment

### DET-004 — Exploit attempt against unpatched exposed service

**Severity:** High

**Related attack paths:** AP-04

**ATT&CK techniques:** T1190, T1595

**Log sources:** Vulnerability scanner, WAF, IDS/IPS, web server logs, cloud security posture data

**Key alert fields:** asset_id, cve, exploit_uri, scanner_source, public_exposure, patch_status, response_code, user_agent

**Detection logic:** Alert when an internet-facing asset with overdue critical patches receives exploit-like traffic, scanning, or suspicious payload patterns.

**Triage questions:**
- Is the asset internet-facing? Is the CVE exploitable? Was the exploit successful? Is there post-exploitation behavior?

**False-positive notes:** Benign scanners and security assessments may trigger. Prioritize when public exposure and overdue patch status are both true.

**Recommended playbook:** PB-004 Exposed Service Exploitation Response

### DET-005 — SOAR playbook disabled or alert pipeline degraded

**Severity:** High

**Related attack paths:** AP-05

**ATT&CK techniques:** T1562

**Log sources:** SOAR audit logs, SIEM health logs, connector telemetry, alert queue metrics

**Key alert fields:** connector_name, playbook_name, actor, action, queue_depth, last_success_time, error_rate, tenant_id

**Detection logic:** Alert when a production playbook, connector, or alert-forwarding path is disabled, errors spike, or alert queues stop moving during active security operations.

**Triage questions:**
- Was this a planned change? Which detections lost automation? Is manual triage active? Are credentials or API tokens changed?

**False-positive notes:** Planned maintenance can trigger. Require change-ticket correlation and time-bounded suppression.

**Recommended playbook:** PB-005 SOAR Failover and Manual Triage

### DET-006 — Unusual outbound transfer of sensitive data

**Severity:** High

**Related attack paths:** AP-06

**ATT&CK techniques:** T1041, T1087

**Log sources:** DLP logs, proxy logs, DNS logs, CASB logs, UEBA, cloud storage audit logs

**Key alert fields:** user_id, data_label, destination_domain, bytes_out, encryption_state, device_id, tenant_id, anomaly_score

**Detection logic:** Alert when labeled sensitive data leaves expected channels, moves unencrypted, or is transferred to rare domains by users with unusual identity or entity context.

**Triage questions:**
- What data label was involved? Was encryption enforced? Is the destination approved? Did the user recently enumerate accounts or data stores?

**False-positive notes:** Bulk reporting exports and approved vendor transfers can trigger. Tune by destination allowlists and data classification.

**Recommended playbook:** PB-006 Data Exposure Response

### DET-007 — Endpoint without active EDR telemetry

**Severity:** Medium

**Related attack paths:** AP-02, AP-05

**ATT&CK techniques:** T1059

**Log sources:** EDR health, asset inventory, MDM, vulnerability management

**Key alert fields:** host_id, owner, last_seen, edr_status, asset_criticality, operating_system, tenant_id

**Detection logic:** Alert when critical or client-facing endpoints stop sending EDR telemetry or are missing from coverage while still active in inventory or network logs.

**Triage questions:**
- Is the endpoint decommissioned? Is the EDR agent unhealthy? Is the host still communicating on the network? Is it tied to a client support path?

**False-positive notes:** Offline devices and rebuilds can trigger. Correlate with inventory status and network activity.

**Recommended playbook:** PB-007 EDR Coverage Restoration

### DET-008 — UEBA enrichment failure or identity context gap

**Severity:** Medium

**Related attack paths:** AP-05, AP-06

**ATT&CK techniques:** T1087

**Log sources:** UEBA pipeline logs, identity directory, HRIS/role feed, SIEM parsing logs

**Key alert fields:** identity_id, enrichment_field, missing_attribute_count, feed_name, parse_error, anomaly_type, tenant_id

**Detection logic:** Alert when UEBA events are missing key enrichment fields such as role, department, privileged status, tenant mapping, or device context.

**Triage questions:**
- Which enrichment source failed? Did high-risk detections lose context? Are privileged users affected? Is there parsing drift after a schema change?

**False-positive notes:** Temporary feed latency may trigger. Escalate when failures persist or affect privileged/security-admin identities.

**Recommended playbook:** PB-008 UEBA Enrichment Recovery


## SOC Triage Matrix

| Severity | Initial SLA | Owner | Escalation Trigger |
|---|---|---|---|
| Critical | 15 minutes | SOC Lead + Incident Commander | multi-tenant exposure, backup destruction, active ransomware, confirmed data exfiltration |
| High | 30 minutes | Tier 2 SOC Analyst | privileged account involved, client console access, lateral movement, failed containment |
| Medium | 4 hours | Tier 1 SOC Analyst | repeated occurrence, coverage gap on critical asset, correlated high-severity signal |
| Low | 1 business day | Queue Owner | pattern repeats or maps to a high-priority attack path |

## Consequence Threads, Detection Rules, and Controls

### V-03 — Weak Access Controls

**Description:** Overly broad permissions or weak authentication can expose client systems, security tools, and administrative consoles to unauthorized access.

**Consequence thread:** Weak access controls -> unrestricted access to critical systems/data -> data exfiltration or system manipulation

**Direct consequence:** Unauthorized users or attackers can access sensitive data, change configurations, or hijack systems.

**Indirect consequence:** Compliance violations, customer loss of trust, legal exposure, and operational disruption.

**ATT&CK-aligned detection opportunities:**
- T1078 (Valid Accounts): Detect impossible travel, unusual privileged login time, privilege escalation, and new admin role assignment.

**Mapped detection rules:**
- DET-001: Impossible travel or unusual privileged login (High)
- DET-003: Backup deletion or recovery tampering (Critical)
- DET-008: UEBA enrichment failure or identity context gap (Medium)

**Mapped controls:**
- C-03: MFA and least-privilege RBAC (Preventive) — Require MFA for privileged consoles; review roles monthly; separate admin and analyst duties.

### V-05 — Ineffective Patch Management

**Description:** Delayed patching can leave known vulnerabilities exploitable across MSSP infrastructure and monitored client environments.

**Consequence thread:** Ineffective patch management -> unpatched vulnerabilities -> attacker exploitation -> compromise or breach

**Direct consequence:** Known vulnerabilities may be exploited to deploy malware or gain access.

**Indirect consequence:** Downtime, client distrust, regulatory non-compliance, and increased remediation costs.

**ATT&CK-aligned detection opportunities:**
- T1190 (Exploit Public-Facing Application): Correlate vulnerability exposure with exploit attempts against internet-facing services.

**Mapped detection rules:**
- DET-004: Exploit attempt against unpatched exposed service (High)

**Mapped controls:**
- C-05: Risk-based patch management SLA (Corrective) — Prioritize critical externally exploitable vulnerabilities and track remediation windows.

### V-02 — Poor Network Segmentation

**Description:** Weak segmentation can allow an attacker who compromises one environment to move laterally toward shared services or other client-management zones.

**Consequence thread:** Poor network segmentation -> unauthorized lateral movement -> critical system compromise -> wider attack impact

**Direct consequence:** Attackers can pivot from one zone to sensitive services, administrative systems, or client-management interfaces.

**Indirect consequence:** Larger breach scope, prolonged downtime, more complex incident response, and possible compliance violations.

**ATT&CK-aligned detection opportunities:**
- T1021 (Remote Services): Detect unusual remote access across management, monitoring, and client zones.
- T1570 (Lateral Tool Transfer): Monitor file transfers between administration zones and client support systems.

**Mapped detection rules:**
- DET-002: Cross-zone remote service access (High)

**Mapped controls:**
- C-02: Network segmentation and client environment isolation (Preventive) — Separate management, monitoring, backup, and client access zones; enforce deny-by-default rules.

### V-04 — Inadequate Data Encryption

**Description:** Sensitive client data may be exposed if encryption, key management, or secure transport controls are weak.

**Consequence thread:** Inadequate encryption -> sensitive data exposure -> theft/interception/manipulation

**Direct consequence:** Sensitive customer or client data can be intercepted or exposed at rest.

**Indirect consequence:** Financial loss, identity theft, fraud exposure, regulatory penalties, and reputational harm.

**ATT&CK-aligned detection opportunities:**
- T1041 (Exfiltration Over C2 Channel): Identify unusual outbound data movement and unencrypted sensitive-data transfer patterns.

**Mapped detection rules:**
- DET-006: Unusual outbound transfer of sensitive data (High)

**Mapped controls:**
- C-04: Encryption and key management (Preventive) — Use TLS for data in transit, encryption at rest, and centralized key rotation policies.

### V-07 — Insufficient EDR Visibility

**Description:** Coverage gaps in EDR telemetry can allow indicators of compromise to remain undetected and delay response.

**Consequence thread:** Insufficient EDR visibility -> detection gaps -> delayed/inaccurate response -> prolonged threat exposure

**Direct consequence:** Important IOCs or endpoint events may not be reported or investigated in time.

**Indirect consequence:** Longer dwell time, increased impact, data loss, operational costs, and compliance risk.

**ATT&CK-aligned detection opportunities:**
- T1059 (Command and Scripting Interpreter): Detect suspicious PowerShell, shell, or script execution where EDR coverage is weak or missing.

**Mapped detection rules:**
- DET-002: Cross-zone remote service access (High)
- DET-007: Endpoint without active EDR telemetry (Medium)

**Mapped controls:**
- C-07: EDR coverage monitoring and telemetry quality checks (Detective) — Track endpoint coverage, stale agents, missing telemetry, and critical asset coverage gaps.

### V-08 — Shared Access Risks in Backup and Recovery

**Description:** Shared or poorly controlled access to backups can enable unauthorized deletion, corruption, or ransomware impact on recovery paths.

**Consequence thread:** Shared backup access -> unauthorized backup access -> corruption/deletion/ransomware impact

**Direct consequence:** Attackers may delete or corrupt backups and prevent reliable recovery.

**Indirect consequence:** Extended downtime, failed recovery, permanent data loss, and severe operational disruption.

**ATT&CK-aligned detection opportunities:**
- T1486 (Data Encrypted for Impact): Monitor backup deletion, backup agent tampering, unusual restore failure, and encryption activity.

**Mapped detection rules:**
- DET-003: Backup deletion or recovery tampering (Critical)

**Mapped controls:**
- C-08: Privileged backup access control and immutable backups (Preventive) — Separate backup admin roles, require MFA, maintain immutable backup tiers, and test restores.

### V-10 — Single Point of Failure in SOAR

**Description:** If the SOAR platform fails or is compromised, incident-response automation and coordination may be degraded.

**Consequence thread:** SOAR single point of failure -> compromise/downtime -> loss of response automation -> increased attack exposure

**Direct consequence:** Incident response workflows may fail or slow down during an active incident.

**Indirect consequence:** Higher MTTD/MTTR, inefficient incident handling, operational disruption, data breach, and regulatory penalties.

**ATT&CK-aligned detection opportunities:**
- T1562 (Impair Defenses): Detect SOAR connector failures, playbook disablement, credential changes, and alert pipeline suppression.

**Mapped detection rules:**
- DET-005: SOAR playbook disabled or alert pipeline degraded (High)

**Mapped controls:**
- C-10: SOAR high availability and manual fallback playbooks (Corrective) — Define HA architecture, backup response procedures, manual runbooks, and periodic failover exercises.

### V-06 — Inadequate Scope and Superficial Assessments

**Description:** Shallow assessments may miss systemic weaknesses in client environments or the MSSP operating model.

**Consequence thread:** Superficial assessments -> overlooked vulnerabilities -> exploitation of unknown weaknesses -> breach or system compromise

**Direct consequence:** Critical weaknesses may remain unidentified and unmitigated.

**Indirect consequence:** Systemic security gaps persist, increasing risk of breach, downtime, and poor defensive planning.

**ATT&CK-aligned detection opportunities:**
- T1595 (Active Scanning): Detect external and internal scanning against unmanaged or out-of-scope assets.

**Mapped detection rules:**
- DET-004: Exploit attempt against unpatched exposed service (High)
- DET-007: Endpoint without active EDR telemetry (Medium)

**Mapped controls:**
- C-06: Assessment scope checklist and evidence review (Detective) — Require full-scope asset, identity, network, and detection coverage before closing assessments.

### V-01 — Insufficient Security Awareness Training

**Description:** MSSP analysts and support staff may be vulnerable to phishing, social engineering, or unsafe handling of client data if training is inconsistent.

**Consequence thread:** Insufficient security awareness training -> reduced vigilance -> phishing/social engineering success -> credential or system compromise

**Direct consequence:** Credentials, analyst workstations, or internal systems may be compromised.

**Indirect consequence:** Client data exposure, reputational damage, regulatory fines, and reduced trust in the MSSP.

**ATT&CK-aligned detection opportunities:**
- T1566 (Phishing): Monitor suspicious email links, attachment execution, credential submission, and analyst-reported phishing.

**Mapped detection rules:**
- DET-001: Impossible travel or unusual privileged login (High)

**Mapped controls:**
- C-01: Security awareness and phishing simulations (Preventive) — Quarterly training with role-based scenarios for SOC analysts, client success, and administrators.

### V-09 — Poor UEBA Data Enrichment

**Description:** Weak enrichment and correlation can cause missed anomalies, false positives, and delayed response to emerging threats.

**Consequence thread:** Poor UEBA enrichment -> inaccurate detection -> missed anomalies/false positives -> inadequate response

**Direct consequence:** UEBA may miss suspicious behavior or overwhelm analysts with poor-quality alerts.

**Indirect consequence:** Delayed response, higher breach probability, analyst fatigue, monetary loss, and reputational harm.

**ATT&CK-aligned detection opportunities:**
- T1087 (Account Discovery): Detect anomalous identity enumeration when UEBA correlation is missing context.

**Mapped detection rules:**
- DET-005: SOAR playbook disabled or alert pipeline degraded (High)
- DET-006: Unusual outbound transfer of sensitive data (High)
- DET-008: UEBA enrichment failure or identity context gap (Medium)

**Mapped controls:**
- C-09: UEBA enrichment and correlation quality review (Detective) — Correlate identity, endpoint, network, and cloud signals; track false positive and false negative patterns.
