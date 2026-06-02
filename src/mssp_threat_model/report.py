from __future__ import annotations

import argparse
import csv
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class Vulnerability:
    id: str
    name: str
    domain: str
    severity: str
    likelihood: str
    impact: str
    affected_capability: str
    description: str


@dataclass(frozen=True)
class ConsequenceThread:
    vulnerability_id: str
    thread: str
    direct_consequence: str
    indirect_consequence: str


@dataclass(frozen=True)
class Control:
    control_id: str
    vulnerability_id: str
    control_name: str
    control_type: str
    mapped_capability: str
    implementation_note: str


@dataclass(frozen=True)
class MitreMapping:
    vulnerability_id: str
    technique_id: str
    technique_name: str
    tactic: str
    detection_opportunity: str
    control_focus: str


@dataclass(frozen=True)
class AttackPath:
    path_id: str
    title: str
    entry_vector: str
    steps: str
    impacted_vulnerabilities: str
    business_impact: str
    priority: str


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    title: str
    related_vulnerabilities: str
    related_attack_paths: str
    techniques: str
    severity: str
    log_sources: str
    alert_fields: str
    detection_logic: str
    triage_questions: str
    false_positive_notes: str
    recommended_playbook: str


@dataclass(frozen=True)
class TriageMatrixEntry:
    severity: str
    initial_sla: str
    owner: str
    required_context: str
    first_actions: str
    escalation_trigger: str


@dataclass(frozen=True)
class SocUseCase:
    use_case_id: str
    title: str
    primary_rule: str
    objective: str
    success_metric: str
    notes: str


SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
LIKELIHOOD_RANK = {"Low": 1, "Medium": 2, "High": 3}
IMPACT_RANK = {"Low": 1, "Medium": 2, "High": 3}
PRIORITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def load_vulnerabilities(path: Path) -> list[Vulnerability]:
    return [Vulnerability(**row) for row in read_csv(path)]


def load_threads(path: Path) -> list[ConsequenceThread]:
    return [ConsequenceThread(**row) for row in read_csv(path)]


def load_controls(path: Path) -> list[Control]:
    return [Control(**row) for row in read_csv(path)]


def load_mitre_mappings(path: Path) -> list[MitreMapping]:
    return [MitreMapping(**row) for row in read_csv(path)]


def load_attack_paths(path: Path) -> list[AttackPath]:
    return [AttackPath(**row) for row in read_csv(path)]


def load_detection_rules(path: Path) -> list[DetectionRule]:
    return [DetectionRule(**row) for row in read_csv(path)]


def load_triage_matrix(path: Path) -> list[TriageMatrixEntry]:
    return [TriageMatrixEntry(**row) for row in read_csv(path)]


def load_soc_use_cases(path: Path) -> list[SocUseCase]:
    return [SocUseCase(**row) for row in read_csv(path)]


def _split_semicolon(value: str) -> list[str]:
    return [item.strip() for item in value.split(";") if item.strip()]


def risk_score(vulnerability: Vulnerability) -> int:
    return (
        SEVERITY_RANK.get(vulnerability.severity, 0) * 3
        + LIKELIHOOD_RANK.get(vulnerability.likelihood, 0) * 2
        + IMPACT_RANK.get(vulnerability.impact, 0) * 3
    )


def risk_band(score: int) -> str:
    if score >= 23:
        return "Critical"
    if score >= 19:
        return "High"
    if score >= 14:
        return "Medium"
    return "Low"


def _group_by(items: Iterable[object], key: str) -> dict[str, list[object]]:
    grouped: dict[str, list[object]] = {}
    for item in items:
        item_key = str(getattr(item, key))
        grouped.setdefault(item_key, []).append(item)
    return grouped


def _detection_rules_for_vulnerability(rules: Iterable[DetectionRule], vulnerability_id: str) -> list[DetectionRule]:
    return [rule for rule in rules if vulnerability_id in _split_semicolon(rule.related_vulnerabilities)]


def build_records(
    vulnerabilities: Iterable[Vulnerability],
    threads: Iterable[ConsequenceThread],
    controls: Iterable[Control],
    mitre_mappings: Iterable[MitreMapping] | None = None,
    detection_rules: Iterable[DetectionRule] | None = None,
) -> list[dict[str, object]]:
    thread_by_id = {thread.vulnerability_id: thread for thread in threads}
    controls_by_id = _group_by(controls, "vulnerability_id")
    mitre_by_id = _group_by(mitre_mappings or [], "vulnerability_id")
    rules = list(detection_rules or [])

    records: list[dict[str, object]] = []
    for vulnerability in vulnerabilities:
        score = risk_score(vulnerability)
        thread = thread_by_id.get(vulnerability.id)
        records.append(
            {
                **asdict(vulnerability),
                "risk_score": score,
                "risk_band": risk_band(score),
                "consequence_thread": asdict(thread) if thread else None,
                "mapped_controls": [asdict(control) for control in controls_by_id.get(vulnerability.id, [])],
                "mitre_mappings": [asdict(mapping) for mapping in mitre_by_id.get(vulnerability.id, [])],
                "detection_rules": [asdict(rule) for rule in _detection_rules_for_vulnerability(rules, vulnerability.id)],
            }
        )
    return sorted(records, key=lambda row: (-int(row["risk_score"]), str(row["id"])))


def build_attack_path_records(attack_paths: Iterable[AttackPath]) -> list[dict[str, object]]:
    records: list[dict[str, object]] = []
    for path in attack_paths:
        row = asdict(path)
        row["step_list"] = [step.strip() for step in path.steps.split("->")]
        row["impacted_vulnerability_list"] = _split_semicolon(path.impacted_vulnerabilities)
        records.append(row)
    return sorted(records, key=lambda row: (PRIORITY_RANK.get(str(row["priority"]), 9), str(row["path_id"])))


def build_detection_rule_records(detection_rules: Iterable[DetectionRule]) -> list[dict[str, object]]:
    records: list[dict[str, object]] = []
    for rule in detection_rules:
        row = asdict(rule)
        row["related_vulnerability_list"] = _split_semicolon(rule.related_vulnerabilities)
        row["related_attack_path_list"] = _split_semicolon(rule.related_attack_paths)
        row["technique_list"] = _split_semicolon(rule.techniques)
        row["log_source_list"] = _split_semicolon(rule.log_sources)
        row["alert_field_list"] = _split_semicolon(rule.alert_fields)
        row["triage_question_list"] = _split_semicolon(rule.triage_questions)
        records.append(row)
    return sorted(records, key=lambda row: (PRIORITY_RANK.get(str(row["severity"]), 9), str(row["rule_id"])))


def build_triage_matrix_records(entries: Iterable[TriageMatrixEntry]) -> list[dict[str, object]]:
    rows = []
    for entry in entries:
        row = asdict(entry)
        row["required_context_list"] = _split_semicolon(entry.required_context)
        row["first_action_list"] = _split_semicolon(entry.first_actions)
        rows.append(row)
    return sorted(rows, key=lambda row: PRIORITY_RANK.get(str(row["severity"]), 9))


def build_soc_use_case_records(use_cases: Iterable[SocUseCase]) -> list[dict[str, object]]:
    return [asdict(use_case) for use_case in use_cases]


def generate_attack_path_mermaid(path_record: dict[str, object]) -> str:
    steps = [str(step) for step in path_record.get("step_list", [])]
    lines = ["flowchart LR"]
    for index, step in enumerate(steps):
        node = f"N{index}"
        safe_label = step.replace('"', "'")
        lines.append(f'    {node}["{safe_label}"]')
        if index:
            lines.append(f"    N{index - 1} --> {node}")
    return "\n".join(lines) + "\n"


def generate_detection_rule_markdown(rule: dict[str, object]) -> str:
    log_sources = ", ".join(rule.get("log_source_list", []))
    fields = ", ".join(rule.get("alert_field_list", []))
    triage = "\n".join(f"- {question}" for question in rule.get("triage_question_list", []))
    return "\n".join(
        [
            f"### {rule['rule_id']} — {rule['title']}",
            "",
            f"**Severity:** {rule['severity']}",
            "",
            f"**Related attack paths:** {', '.join(rule.get('related_attack_path_list', []))}",
            "",
            f"**ATT&CK techniques:** {', '.join(rule.get('technique_list', []))}",
            "",
            f"**Log sources:** {log_sources}",
            "",
            f"**Key alert fields:** {fields}",
            "",
            f"**Detection logic:** {rule['detection_logic']}",
            "",
            "**Triage questions:**",
            triage or "- Not defined",
            "",
            f"**False-positive notes:** {rule['false_positive_notes']}",
            "",
            f"**Recommended playbook:** {rule['recommended_playbook']}",
            "",
        ]
    )


def generate_markdown(
    records: list[dict[str, object]],
    attack_paths: list[dict[str, object]] | None = None,
    detection_rules: list[dict[str, object]] | None = None,
    triage_matrix: list[dict[str, object]] | None = None,
    soc_use_cases: list[dict[str, object]] | None = None,
) -> str:
    attack_paths = attack_paths or []
    detection_rules = detection_rules or []
    triage_matrix = triage_matrix or []
    soc_use_cases = soc_use_cases or []
    critical_or_high = [row for row in records if row["risk_band"] in {"Critical", "High"}]
    domains = sorted({str(row["domain"]) for row in records})
    mapped_techniques = sorted({mapping["technique_id"] for row in records for mapping in row.get("mitre_mappings", [])})

    lines = [
        "# Cipher Shield Security MSSP Threat Model Report",
        "",
        "## Executive Summary",
        "",
        "Cipher Shield Security is a fictitious MSSP that provides security monitoring, incident response, threat intelligence, and compliance support for small and medium-sized organizations.",
        "This report converts the original academic threat-modeling assignment into a structured, portfolio-ready risk register with consequence threads, mapped controls, MITRE ATT&CK-aligned detection opportunities, attack-path narratives, detection rules, triage guidance, and SOC response artifacts.",
        "",
        f"- Total vulnerabilities modeled: {len(records)}",
        f"- High/Critical risks: {len(critical_or_high)}",
        f"- Attack paths modeled: {len(attack_paths)}",
        f"- Detection rules modeled: {len(detection_rules)}",
        f"- SOC use cases modeled: {len(soc_use_cases)}",
        f"- MITRE ATT&CK techniques mapped: {len(mapped_techniques)}",
        f"- Security domains covered: {', '.join(domains)}",
        "",
        "## Risk Register",
        "",
        "| ID | Vulnerability | Domain | Risk Band | Score | Affected Capability |",
        "|---|---|---|---|---:|---|",
    ]
    for row in records:
        lines.append(
            f"| {row['id']} | {row['name']} | {row['domain']} | {row['risk_band']} | {row['risk_score']} | {row['affected_capability']} |"
        )

    lines.extend(["", "## SOC Use Cases", ""])
    lines.extend(["| Use Case | Title | Primary Rule | Objective | Success Metric |", "|---|---|---|---|---|"])
    for use_case in soc_use_cases:
        lines.append(
            f"| {use_case['use_case_id']} | {use_case['title']} | {use_case['primary_rule']} | {use_case['objective']} | {use_case['success_metric']} |"
        )

    lines.extend(["", "## MITRE ATT&CK Mapping", ""])
    lines.extend(["| Vulnerability | Technique | Tactic | Detection Opportunity |", "|---|---|---|---|"])
    for row in records:
        for mapping in row.get("mitre_mappings", []):
            lines.append(
                f"| {row['id']} | {mapping['technique_id']} — {mapping['technique_name']} | {mapping['tactic']} | {mapping['detection_opportunity']} |"
            )

    if attack_paths:
        lines.extend(["", "## Attack Paths", ""])
        for path in attack_paths:
            steps = " → ".join(str(step) for step in path["step_list"])
            impacted = ", ".join(str(vuln) for vuln in path["impacted_vulnerability_list"])
            lines.extend(
                [
                    f"### {path['path_id']} — {path['title']}",
                    "",
                    f"**Priority:** {path['priority']}",
                    "",
                    f"**Entry vector:** {path['entry_vector']}",
                    "",
                    f"**Path:** {steps}",
                    "",
                    f"**Impacted vulnerabilities:** {impacted}",
                    "",
                    f"**Business impact:** {path['business_impact']}",
                    "",
                ]
            )

    if detection_rules:
        lines.extend(["", "## Detection Engineering Rules", ""])
        for rule in detection_rules:
            lines.append(generate_detection_rule_markdown(rule).rstrip())
            lines.append("")

    if triage_matrix:
        lines.extend(["", "## SOC Triage Matrix", ""])
        lines.extend(["| Severity | Initial SLA | Owner | Escalation Trigger |", "|---|---|---|---|"])
        for entry in triage_matrix:
            lines.append(f"| {entry['severity']} | {entry['initial_sla']} | {entry['owner']} | {entry['escalation_trigger']} |")

    lines.extend(["", "## Consequence Threads, Detection Rules, and Controls", ""])
    for row in records:
        thread = row["consequence_thread"] or {}
        controls = row["mapped_controls"] or []
        mappings = row.get("mitre_mappings", [])
        rules = row.get("detection_rules", [])
        lines.extend(
            [
                f"### {row['id']} — {row['name']}",
                "",
                f"**Description:** {row['description']}",
                "",
                f"**Consequence thread:** {thread.get('thread', 'Not mapped')}",
                "",
                f"**Direct consequence:** {thread.get('direct_consequence', 'Not mapped')}",
                "",
                f"**Indirect consequence:** {thread.get('indirect_consequence', 'Not mapped')}",
                "",
                "**ATT&CK-aligned detection opportunities:**",
            ]
        )
        if mappings:
            for mapping in mappings:
                lines.append(f"- {mapping['technique_id']} ({mapping['technique_name']}): {mapping['detection_opportunity']}")
        else:
            lines.append("- Not mapped")

        lines.append("")
        lines.append("**Mapped detection rules:**")
        if rules:
            for rule in rules:
                lines.append(f"- {rule['rule_id']}: {rule['title']} ({rule['severity']})")
        else:
            lines.append("- Not mapped")

        lines.append("")
        lines.append("**Mapped controls:**")
        for control in controls:
            lines.append(f"- {control['control_id']}: {control['control_name']} ({control['control_type']}) — {control['implementation_note']}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def write_outputs(
    records: list[dict[str, object]],
    attack_paths: list[dict[str, object]],
    detection_rules: list[dict[str, object]],
    triage_matrix: list[dict[str, object]],
    soc_use_cases: list[dict[str, object]],
    outdir: Path,
) -> None:
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "mssp_threat_model_report.md").write_text(
        generate_markdown(records, attack_paths, detection_rules, triage_matrix, soc_use_cases), encoding="utf-8"
    )
    (outdir / "mssp_threat_model_report.json").write_text(
        json.dumps(
            {
                "vulnerabilities": records,
                "attack_paths": attack_paths,
                "detection_rules": detection_rules,
                "triage_matrix": triage_matrix,
                "soc_use_cases": soc_use_cases,
            },
            indent=2,
        ),
        encoding="utf-8",
    )


def write_attack_path_diagrams(attack_paths: list[dict[str, object]], outdir: Path) -> None:
    outdir.mkdir(parents=True, exist_ok=True)
    for path in attack_paths:
        filename = f"{str(path['path_id']).lower()}_attack_path.mmd"
        (outdir / filename).write_text(generate_attack_path_mermaid(path), encoding="utf-8")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate a structured MSSP threat-model report.")
    parser.add_argument("--vulnerabilities", default="data/vulnerabilities.csv", help="Path to vulnerabilities CSV.")
    parser.add_argument("--threads", default="data/consequence_threads.csv", help="Path to consequence threads CSV.")
    parser.add_argument("--controls", default="data/controls.csv", help="Path to mapped controls CSV.")
    parser.add_argument("--mitre", default="data/mitre_mapping.csv", help="Path to MITRE ATT&CK mapping CSV.")
    parser.add_argument("--attack-paths", default="data/attack_paths.csv", help="Path to attack paths CSV.")
    parser.add_argument("--detection-rules", default="data/detection_rules.csv", help="Path to detection rules CSV.")
    parser.add_argument("--triage-matrix", default="data/triage_matrix.csv", help="Path to SOC triage matrix CSV.")
    parser.add_argument("--soc-use-cases", default="data/soc_use_cases.csv", help="Path to SOC use cases CSV.")
    parser.add_argument("--outdir", default="reports", help="Directory for generated reports.")
    parser.add_argument("--diagram-dir", default="diagrams/generated", help="Directory for generated Mermaid attack-path diagrams.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    vulnerabilities = load_vulnerabilities(Path(args.vulnerabilities))
    threads = load_threads(Path(args.threads))
    controls = load_controls(Path(args.controls))
    mitre_mappings = load_mitre_mappings(Path(args.mitre))
    attack_paths = build_attack_path_records(load_attack_paths(Path(args.attack_paths)))
    detection_rules = build_detection_rule_records(load_detection_rules(Path(args.detection_rules)))
    triage_matrix = build_triage_matrix_records(load_triage_matrix(Path(args.triage_matrix)))
    soc_use_cases = build_soc_use_case_records(load_soc_use_cases(Path(args.soc_use_cases)))
    records = build_records(vulnerabilities, threads, controls, mitre_mappings, load_detection_rules(Path(args.detection_rules)))
    write_outputs(records, attack_paths, detection_rules, triage_matrix, soc_use_cases, Path(args.outdir))
    write_attack_path_diagrams(attack_paths, Path(args.diagram_dir))
    high_count = sum(1 for row in records if row["risk_band"] in {"Critical", "High"})
    print(
        f"Generated MSSP threat-model report for {len(records)} vulnerabilities, "
        f"{len(attack_paths)} attack paths, {len(detection_rules)} detection rules, "
        f"and {high_count} High/Critical risks."
    )
