from typing import Literal, Optional, Any, Union
from pydantic import BaseModel, Field, field_validator

class Observation(BaseModel):
    observation_id: str
    type: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    confidence: float
    summary: str
    event_ids: list[str]
    entities: list[str]
    time_from: str
    time_to: str
    mitre_hint: Optional[str] = None
    detector: str

    @field_validator("mitre_hint", mode="before")
    @classmethod
    def _normalize_mitre_hint(cls, v):
        """Accept a list and extract the first element."""
        if isinstance(v, list):
            return v[0] if v else None
        return v

class CandidateCase(BaseModel):
    case_id: str
    title_hint: str
    observation_ids: list[str]
    event_ids: list[str]
    entity_ids: list[str]
    time_from: str
    time_to: str
    observations: list[Observation]
    severity: Literal["critical", "high", "medium", "low", "info"]

class CaseDraft(BaseModel):
    case_id: str
    narrative: str
    key_findings: list[str]
    incident_label: str
    candidate_techniques: list[dict[str, Any]]
    affected_entities: list[str]
    iocs: list[dict[str, Any]]
    confidence: float
    timeline: list[dict[str, Any]]

class HybridAnalysisResult(BaseModel):
    strategy: str
    total_records: int
    total_observations: int
    observation_coverage: float
    used_llm_fallback: bool
    cases: list[CandidateCase]
    classifications: list[dict[str, Any]]
    playbook: dict[str, Any]
