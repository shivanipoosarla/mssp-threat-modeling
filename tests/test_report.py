from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from mssp_threat_model.report import (  # noqa: E402
    build_attack_path_records,
    build_detection_rule_records,
    build_records,
    build_soc_use_case_records,
    build_triage_matrix_records,
    generate_attack_path_mermaid,
    generate_markdown,
    load_attack_paths,
    load_controls,
    load_detection_rules,
    load_mitre_mappings,
    load_soc_use_cases,
    load_threads,
    load_triage_matrix,
    load_vulnerabilities,
    write_attack_path_diagrams,
    write_outputs,
)


class ThreatModelReportTests(unittest.TestCase):
    def setUp(self):
        self.root = ROOT
        self.vulnerabilities = load_vulnerabilities(self.root / "data" / "vulnerabilities.csv")
        self.threads = load_threads(self.root / "data" / "consequence_threads.csv")
        self.controls = load_controls(self.root / "data" / "controls.csv")
        self.mitre = load_mitre_mappings(self.root / "data" / "mitre_mapping.csv")
        self.attack_paths = build_attack_path_records(load_attack_paths(self.root / "data" / "attack_paths.csv"))
        self.detection_rules_raw = load_detection_rules(self.root / "data" / "detection_rules.csv")
        self.detection_rules = build_detection_rule_records(self.detection_rules_raw)
        self.triage_matrix = build_triage_matrix_records(load_triage_matrix(self.root / "data" / "triage_matrix.csv"))
        self.soc_use_cases = build_soc_use_case_records(load_soc_use_cases(self.root / "data" / "soc_use_cases.csv"))

    def test_loads_ten_vulnerabilities(self):
        self.assertEqual(len(self.vulnerabilities), 10)
        self.assertEqual(self.vulnerabilities[0].id, "V-01")

    def test_each_vulnerability_has_thread_control_mitre_and_detection_mapping(self):
        records = build_records(self.vulnerabilities, self.threads, self.controls, self.mitre, self.detection_rules_raw)
        self.assertEqual(len(records), 10)
        self.assertTrue(all(record["consequence_thread"] for record in records))
        self.assertTrue(all(record["mapped_controls"] for record in records))
        self.assertTrue(all(record["mitre_mappings"] for record in records))
        self.assertTrue(all(record["detection_rules"] for record in records))

    def test_attack_paths_are_loaded_and_split_into_steps(self):
        self.assertEqual(len(self.attack_paths), 6)
        ransomware_path = next(path for path in self.attack_paths if path["path_id"] == "AP-03")
        self.assertEqual(ransomware_path["priority"], "Critical")
        self.assertIn("V-08", ransomware_path["impacted_vulnerability_list"])
        self.assertGreaterEqual(len(ransomware_path["step_list"]), 4)

    def test_detection_rules_are_loaded_and_normalized(self):
        self.assertEqual(len(self.detection_rules), 8)
        backup_rule = next(rule for rule in self.detection_rules if rule["rule_id"] == "DET-003")
        self.assertEqual(backup_rule["severity"], "Critical")
        self.assertIn("T1486", backup_rule["technique_list"])
        self.assertIn("Backup platform audit logs", backup_rule["log_source_list"])
        self.assertIn("V-08", backup_rule["related_vulnerability_list"])

    def test_triage_matrix_and_soc_use_cases_load(self):
        self.assertEqual(len(self.triage_matrix), 4)
        self.assertEqual(self.triage_matrix[0]["severity"], "Critical")
        self.assertEqual(len(self.soc_use_cases), 6)
        self.assertEqual(self.soc_use_cases[0]["primary_rule"], "DET-001")

    def test_mermaid_generation_contains_flow_edges(self):
        diagram = generate_attack_path_mermaid(self.attack_paths[0])
        self.assertIn("flowchart LR", diagram)
        self.assertIn("-->", diagram)

    def test_markdown_contains_core_sections(self):
        records = build_records(self.vulnerabilities, self.threads, self.controls, self.mitre, self.detection_rules_raw)
        md = generate_markdown(records, self.attack_paths, self.detection_rules, self.triage_matrix, self.soc_use_cases)
        self.assertIn("# Cipher Shield Security MSSP Threat Model Report", md)
        self.assertIn("## MITRE ATT&CK Mapping", md)
        self.assertIn("## Attack Paths", md)
        self.assertIn("## Detection Engineering Rules", md)
        self.assertIn("## SOC Triage Matrix", md)
        self.assertIn("DET-003", md)
        self.assertIn("Backup deletion or recovery tampering", md)
        self.assertIn("Ransomware impact through backup access weakness", md)

    def test_writes_markdown_json_and_diagram_outputs(self):
        records = build_records(self.vulnerabilities, self.threads, self.controls, self.mitre, self.detection_rules_raw)
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp) / "reports"
            diagram_dir = Path(tmp) / "diagrams"
            write_outputs(records, self.attack_paths, self.detection_rules, self.triage_matrix, self.soc_use_cases, outdir)
            write_attack_path_diagrams(self.attack_paths, diagram_dir)
            self.assertTrue((outdir / "mssp_threat_model_report.md").exists())
            self.assertTrue((outdir / "mssp_threat_model_report.json").exists())
            self.assertTrue((diagram_dir / "ap-03_attack_path.mmd").exists())
            payload = (outdir / "mssp_threat_model_report.json").read_text(encoding="utf-8")
            self.assertIn('"detection_rules"', payload)
            self.assertIn('"triage_matrix"', payload)


if __name__ == "__main__":
    unittest.main()
