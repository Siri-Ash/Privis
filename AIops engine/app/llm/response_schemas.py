"""Pydantic schema for structured AI reasoning & recommendation output."""

from typing import List
from pydantic import BaseModel, Field


class LLMRecommendationOutput(BaseModel):
    """Strict schema for AI incident explanations and remediation recommendations."""
    incident_summary: str = Field(..., description="High-level 1-sentence incident headline")
    what_happened: str = Field(..., description="Plain-English explanation of the observed behavior")
    probable_root_cause: str = Field(..., description="Evidence-backed hypothesis for the failure")
    confidence: str = Field(default="medium", description="Confidence level: low, medium, high")
    supporting_evidence: List[str] = Field(default_factory=list, description="Verifiable facts and metrics")
    recommended_actions: List[str] = Field(default_factory=list, description="Immediate corrective mitigation steps")
    additional_investigation: List[str] = Field(default_factory=list, description="Deeper triage checks")
