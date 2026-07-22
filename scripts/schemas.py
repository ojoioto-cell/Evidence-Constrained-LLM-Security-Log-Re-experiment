#!/usr/bin/env python3
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

TechniqueId = Literal["T1059", "T1190", "T1047", "T1071", "T0000"]
TacticId = Literal["TA0001", "TA0002", "TA0011", "TA0000"]


class SecurityLogAnalysis(BaseModel):
    """Provider-neutral structured LLM output schema used across all APIs."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(min_length=1, max_length=64)
    intrusion: Literal[0, 1]
    technique: list[TechniqueId] = Field(min_length=1, max_length=2)
    tactic: list[TacticId] = Field(min_length=1, max_length=2)
    evidence: list[str] = Field(min_length=0, max_length=4)
    confidence: float = Field(ge=0.0, le=1.0)
