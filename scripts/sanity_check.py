#!/usr/bin/env python3
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from common import PACKAGE_ROOT, canonical_observable_text, load_json


@dataclass
class RuleMatchResult:
    matched: bool
    technique: str
    tactic: str
    matched_rule_ids: list[str]
    matched_techniques: list[str]
    matched_spans: list[str]


class SanityRuleEngine:
    def __init__(self, config_path: Path | None = None):
        config = load_json(config_path or PACKAGE_ROOT / "config" / "sanity_rules.json")
        self.version = config["rule_set_version"]
        self.rules: list[dict[str, Any]] = []
        for raw in config["rules"]:
            rule = dict(raw)
            rule["compiled"] = re.compile(rule["pattern"], re.IGNORECASE)
            self.rules.append(rule)

    def evaluate(self, event: dict[str, Any]) -> RuleMatchResult:
        source = str(event.get("log_source", ""))
        text = canonical_observable_text(event)
        matches: list[tuple[int, dict[str, Any], str]] = []
        for rule in self.rules:
            if rule["log_source"] != source:
                continue
            match = rule["compiled"].search(text)
            if match:
                matches.append((int(rule["priority"]), rule, match.group(0)))
        if not matches:
            return RuleMatchResult(False, "T0000", "TA0000", [], [], [])
        matches.sort(key=lambda x: (x[0], x[1]["rule_id"]))
        top_rule = matches[0][1]
        ids = [rule["rule_id"] for _, rule, _ in matches]
        techniques = list(dict.fromkeys(rule["technique"] for _, rule, _ in matches))
        spans = [span for _, _, span in matches]
        return RuleMatchResult(True, top_rule["technique"], top_rule["tactic"], ids, techniques, spans)
