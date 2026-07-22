"""Offline package tests. No API request is made and no experimental metric is produced."""
from __future__ import annotations

import csv
import json
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

from common import iter_jsonl, load_json, read_id_file, sha256_file  # noqa: E402
from evaluate_pipeline import binary_metrics, full_pipeline_failure_stage, macro_f1  # noqa: E402
from run_llm_inference import assert_public_event, resolve_sampling_settings  # noqa: E402
from providers.anthropic_provider import AnthropicProvider  # noqa: E402
from providers.gemini_provider import GeminiProvider  # noqa: E402
from sanity_check import SanityRuleEngine  # noqa: E402
from strict_evidence_match import strict_evidence_match  # noqa: E402
from validator import load_mapping, validate_output  # noqa: E402


class PackageDataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.events = list(iter_jsonl(ROOT / "data" / "events_public.jsonl"))
        with (ROOT / "data" / "labels_private.csv").open("r", encoding="utf-8-sig", newline="") as f:
            cls.labels = list(csv.DictReader(f))
        cls.events_by_id = {r["event_id"]: r for r in cls.events}
        cls.labels_by_id = {r["event_id"]: r for r in cls.labels}

    def test_dataset_counts_and_uniqueness(self) -> None:
        self.assertEqual(len(self.events), 4800)
        self.assertEqual(len(self.labels), 4800)
        self.assertEqual(len(self.events_by_id), 4800)
        self.assertEqual(set(self.events_by_id), set(self.labels_by_id))
        self.assertEqual(len({r["message"] for r in self.events}), 4800)

        attack = [r for r in self.labels if r["intrusion"] == "1"]
        benign = [r for r in self.labels if r["intrusion"] == "0"]
        self.assertEqual((len(attack), len(benign)), (3600, 1200))
        self.assertEqual(Counter(r["primary_technique"] for r in attack), Counter({
            "T1059": 900, "T1190": 900, "T1047": 900, "T1071": 900,
        }))
        self.assertEqual(Counter(r["obfuscation_level"] for r in attack), Counter({
            "None": 1033, "Easy": 1209, "Medium": 648, "Hard": 710,
        }))

    def test_public_records_pass_recursive_leakage_guard(self) -> None:
        for event in self.events:
            assert_public_event(event)

    def test_nested_private_key_is_rejected(self) -> None:
        event = dict(self.events[0])
        event["normalized"] = dict(event["normalized"])
        event["normalized"]["obfuscation_level"] = "Hard"
        with self.assertRaises(ValueError):
            assert_public_event(event)

    def test_subset_sizes(self) -> None:
        expected = {
            "smoke_subset_ids.txt": 80,
            "stability_subset_ids.txt": 480,
            "model_comparison_subset_ids.txt": 1200,
        }
        all_ids = set(self.events_by_id)
        for name, count in expected.items():
            ids = read_id_file(ROOT / "data" / name)
            self.assertIsNotNone(ids)
            self.assertEqual(len(ids or set()), count)
            self.assertTrue((ids or set()) <= all_ids)

    def test_dataset_manifest_hashes(self) -> None:
        manifest = load_json(ROOT / "data" / "dataset_manifest.json")
        self.assertEqual(manifest["dataset_version"], (ROOT / "VERSION").read_text(encoding="utf-8").strip())
        for name, meta in manifest["files"].items():
            self.assertEqual(sha256_file(ROOT / "data" / name), meta["sha256"])


    def test_paper_ready_static_tables_exist(self) -> None:
        required = [
            "table_3a_structured_output_schema.csv",
            "table_3b_validator_rules.csv",
            "table_3c_sanity_check_rules.csv",
            "table_4a_log_source_distribution.csv",
            "table_4b_condition_generation_examples.csv",
            "table_4c_technique_tactic_label_distribution.csv",
            "table_4d_log_source_tactic_obfuscation_cross_distribution.csv",
            "table_4e_evaluation_policy.csv",
            "table_4f_api_decoding_settings_template.csv",
            "table_5c_error_classification_criteria.csv",
            "paper_table_index.csv",
        ]
        for name in required:
            self.assertTrue((ROOT / "data" / name).is_file(), name)


    def test_multi_provider_entrypoints_and_configuration(self) -> None:
        required = [
            "scripts/providers/openai_provider.py",
            "scripts/providers/anthropic_provider.py",
            "scripts/providers/gemini_provider.py",
            "RUN_ALL_WINDOWS.ps1",
            "RUN_ALL_WINDOWS.bat",
            "RUN_ALL_LINUX_MAC.sh",
            "ALL_IN_ONE_UBUNTU.sh",
            "scripts/check_runtime.py",
            "scripts/verify_preflight.py",
            "docs/MULTI_PROVIDER_RUN_KO.md",
            "docs/ALL_IN_ONE_UBUNTU_KO.md",
        ]
        for rel in required:
            self.assertTrue((ROOT / rel).is_file(), rel)
        env_text = (ROOT / ".env.example").read_text(encoding="utf-8")
        for key in [
            "OPENAI_API_KEY=", "ANTHROPIC_API_KEY=", "GEMINI_API_KEY=",
            "OPENAI_MODEL=", "ANTHROPIC_MODEL=", "GEMINI_MODEL=",
            "OPENAI_STORE=false",
        ]:
            self.assertIn(key, env_text)
        self.assertIn("GEMINI_MODEL=gemini-3.1-flash-lite", env_text)
        self.assertIn("EXPERIMENT_TOP_P=1.0", env_text)
        all_in_one = (ROOT / "ALL_IN_ONE_UBUNTU.sh").read_text(encoding="utf-8")
        for option in [
            "--check-only", "--preflight", "--full", "--confirm-paid",
            "--repair-deps", "--python", "--system-wide", "--preflight-providers",
        ]:
            self.assertIn(option, all_in_one)
        self.assertIn("--require-system-python", all_in_one)
        self.assertNotIn("python3 -m venv", all_in_one)
        self.assertNotIn("$ROOT/.venv/bin/python", all_in_one)
        linux_runner = (ROOT / "RUN_ALL_LINUX_MAC.sh").read_text(encoding="utf-8")
        self.assertIn("--require-system-python", linux_runner)
        self.assertNotIn("$ROOT/.venv/bin/python", linux_runner)
        gemini_text = (ROOT / "scripts" / "providers" / "gemini_provider.py").read_text(encoding="utf-8")
        self.assertIn('"response_json_schema": self.response_json_schema()', gemini_text)
        self.assertNotIn('"response_schema": SecurityLogAnalysis', gemini_text)
        header = (ROOT / "templates" / "final_results_upload_schema.csv").read_text(encoding="utf-8-sig").splitlines()[0]
        self.assertIn("Provider", header.split(","))

    def test_gold_evidence_is_exact_message_substring(self) -> None:
        for label in self.labels:
            message = self.events_by_id[label["event_id"]]["message"]
            for span in json.loads(label["gold_evidence_json"]):
                self.assertIn(span, message)


class PipelineComponentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.events = {r["event_id"]: r for r in iter_jsonl(ROOT / "data" / "events_public.jsonl")}
        with (ROOT / "data" / "labels_private.csv").open("r", encoding="utf-8-sig", newline="") as f:
            cls.labels = list(csv.DictReader(f))
        cls.mapping = load_mapping()

    def _attack_example(self) -> tuple[dict, dict]:
        label = next(r for r in self.labels if r["intrusion"] == "1")
        return self.events[label["event_id"]], label

    def test_validator_accepts_valid_attack_output(self) -> None:
        event, label = self._attack_example()
        evidence = json.loads(label["gold_evidence_json"])[0]
        obj = {
            "event_id": event["event_id"],
            "intrusion": 1,
            "technique": [label["primary_technique"]],
            "tactic": [label["primary_tactic"]],
            "evidence": [evidence],
            "confidence": 0.8,
        }
        result = validate_output(obj, event, self.mapping)
        self.assertTrue(result.valid, result.hard_errors)
        evidence_result = strict_evidence_match(event, result.normalized)
        self.assertTrue(evidence_result.exact_all)

    def test_validator_rejects_identity_and_tactic_errors(self) -> None:
        event, label = self._attack_example()
        obj = {
            "event_id": "WRONG-ID",
            "intrusion": 1,
            "technique": [label["primary_technique"]],
            "tactic": ["TA0011" if label["primary_tactic"] != "TA0011" else "TA0002"],
            "evidence": [json.loads(label["gold_evidence_json"])[0]],
            "confidence": 0.8,
        }
        result = validate_output(obj, event, self.mapping)
        self.assertFalse(result.valid)
        self.assertIn("event_id_mismatch", result.hard_errors)
        self.assertTrue(any(x.startswith("technique_tactic_mismatch") for x in result.hard_errors))

    def test_sanity_engine_has_correct_attack_matches(self) -> None:
        engine = SanityRuleEngine()
        correct = 0
        for label in self.labels:
            if label["intrusion"] != "1":
                continue
            result = engine.evaluate(self.events[label["event_id"]])
            if label["primary_technique"] in result.matched_techniques:
                correct += 1
        self.assertGreater(correct, 0)

    def test_metric_zero_division_and_macro(self) -> None:
        rows = [
            {"truth_intrusion": 1, "pred_intrusion": 1, "truth_technique": "T1059", "pred_technique": "T1059"},
            {"truth_intrusion": 1, "pred_intrusion": 0, "truth_technique": "T1190", "pred_technique": "T0000"},
            {"truth_intrusion": 0, "pred_intrusion": 0, "truth_technique": "T0000", "pred_technique": "T0000"},
            {"truth_intrusion": 0, "pred_intrusion": 1, "truth_technique": "T0000", "pred_technique": "T1059"},
        ]
        bm = binary_metrics(rows)
        self.assertEqual((bm["TP"], bm["FP"], bm["TN"], bm["FN"]), (1, 1, 1, 1))
        self.assertAlmostEqual(float(bm["F1"]), 0.5)
        self.assertAlmostEqual(macro_f1(rows, ["T1059", "T1190"]), (2 / 3 + 0) / 2)

    def test_provider_sampling_parameter_compatibility(self) -> None:
        temp, top_p, policy = resolve_sampling_settings("anthropic", 0.1, 1.0)
        self.assertEqual(temp, 0.1)
        self.assertIsNone(top_p)
        self.assertIn("top_p_omitted", policy)

        openai = resolve_sampling_settings("openai", 0.1, 1.0)
        gemini = resolve_sampling_settings("gemini", 0.1, 1.0)
        self.assertEqual(openai[:2], (0.1, 1.0))
        self.assertEqual(gemini[:2], (0.1, 1.0))
        self.assertEqual(openai[2], "as_requested")
        self.assertEqual(gemini[2], "as_requested")

    def test_anthropic_adapter_never_sends_temperature_and_top_p_together(self) -> None:
        class FakeResponse:
            content = []
            usage = None
            parsed_output = {
                "event_id": "EVT-TEST",
                "intrusion": 0,
                "technique": ["T0000"],
                "tactic": ["TA0000"],
                "evidence": [],
                "confidence": 0.5,
            }
            stop_reason = "end_turn"
            id = "msg_test"
            model = "claude-haiku-4-5-20251001"
            stop_sequence = None
            service_tier = None

        class FakeMessages:
            def __init__(self) -> None:
                self.kwargs = None

            def parse(self, **kwargs):
                self.kwargs = kwargs
                return FakeResponse()

        class FakeClient:
            def __init__(self) -> None:
                self.messages = FakeMessages()

        client = FakeClient()
        provider = object.__new__(AnthropicProvider)
        result = provider.call(
            client,
            model="claude-haiku-4-5-20251001",
            system_prompt="system",
            user_prompt="user",
            max_output_tokens=512,
            temperature=0.1,
            top_p=1.0,
            reasoning_effort=None,
            store=False,
        )
        self.assertEqual(result.status, "success")
        self.assertEqual(client.messages.kwargs["temperature"], 0.1)
        self.assertNotIn("top_p", client.messages.kwargs)
        self.assertEqual(result.provider_metadata["top_p_sent"], None)

    def test_gemini_numeric_enum_uses_response_json_schema(self) -> None:
        """Exercise google-genai request serialization without a network call."""
        provider = GeminiProvider()
        client = provider.create_client(api_key="offline-test-placeholder", timeout_seconds=5.0)
        captured: dict = {}
        api_client = client._api_client
        original_request = api_client.request

        def fake_request(method, path, request_dict, http_options=None):
            captured.update({"method": method, "path": path, "request": request_dict})
            response_body = json.dumps({
                "candidates": [{
                    "content": {"parts": [{"text": json.dumps({
                        "event_id": "TEST-EVENT",
                        "intrusion": 1,
                        "technique": ["T1059"],
                        "tactic": ["TA0002"],
                        "evidence": ["cmd.exe"],
                        "confidence": 0.8,
                    })}]},
                    "finishReason": "STOP",
                }],
                "usageMetadata": {
                    "promptTokenCount": 1,
                    "candidatesTokenCount": 1,
                    "totalTokenCount": 2,
                },
                "modelVersion": "offline-test-model",
            })
            return SimpleNamespace(body=response_body, headers={})

        api_client.request = fake_request
        try:
            result = provider.call(
                client,
                model="offline-test-model",
                system_prompt="Return JSON.",
                user_prompt="Offline transport test.",
                max_output_tokens=64,
                temperature=0.1,
                top_p=1.0,
                reasoning_effort=None,
                store=False,
            )
        finally:
            api_client.request = original_request
            close = getattr(client, "close", None)
            if callable(close):
                close()

        generation_config = captured["request"]["generationConfig"]
        self.assertIn("responseJsonSchema", generation_config)
        self.assertNotIn("responseSchema", generation_config)
        intrusion_schema = generation_config["responseJsonSchema"]["properties"]["intrusion"]
        self.assertEqual(intrusion_schema["type"], "integer")
        self.assertEqual(intrusion_schema["enum"], [0, 1])
        self.assertNotIn("minLength", generation_config["responseJsonSchema"]["properties"]["event_id"])
        self.assertEqual(result.status, "success")
        self.assertEqual(result.parsed["intrusion"], 1)
        self.assertEqual(result.provider_metadata["structured_output_transport"], "response_json_schema")

    def test_full_pipeline_failure_stage_priority(self) -> None:
        base = {
            "truth_intrusion": 1,
            "full_pred_intrusion": 0,
            "llm_intrusion": 1,
            "validator_valid": True,
            "sanity_matched": False,
            "technique_agreement": False,
            "evidence_exact_all": False,
        }
        self.assertEqual(full_pipeline_failure_stage(base), "Sanity-Check rejection")


if __name__ == "__main__":
    unittest.main(verbosity=2)
