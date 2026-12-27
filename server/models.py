"""Pydantic request/response models for the API."""

from __future__ import annotations

from pydantic import BaseModel, field_validator


class AnalyzeRequest(BaseModel):
    text: str
    consent: bool | None = None

    @field_validator("text")
    @classmethod
    def text_max_length(cls, v: str) -> str:
        if len(v) > 10000:
            raise ValueError("Text must not exceed 10000 characters")
        return v


class ScanUrlRequest(BaseModel):
    url: str
    consent: bool | None = None

    @field_validator("url")
    @classmethod
    def url_valid(cls, v: str) -> str:
        if len(v) > 2000:
            raise ValueError("URL must not exceed 2000 characters")
        if not v.lower().startswith(("http://", "https://")):
            raise ValueError("URL must start with http:// or https://")
        return v


class ScanPageRequest(BaseModel):
    url: str
    content: str
    signals: dict[str, object] | None = None
    consent: bool | None = None

    @field_validator("url")
    @classmethod
    def url_valid(cls, v: str) -> str:
        if len(v) > 2000:
            raise ValueError("URL must not exceed 2000 characters")
        if v and not v.lower().startswith(("http://", "https://")):
            raise ValueError("URL must start with http:// or https://")
        return v

    @field_validator("content")
    @classmethod
    def content_max_length(cls, v: str) -> str:
        if len(v) > 50000:
            raise ValueError("Content must not exceed 50000 characters")
        return v


class ReportRequest(BaseModel):
    url: str
    source: str | None = None
    notes: str | None = None


class ExplainRequest(BaseModel):
    text: str
    reasons: list[str] | None = None
    risk_level: str
    scam_probability: int

    @field_validator("text")
    @classmethod
    def text_max_length(cls, v: str) -> str:
        if len(v) > 10000:
            raise ValueError("Text must not exceed 10000 characters")
        return v


class ExplainResponse(BaseModel):
    explanation: str


class ThreatCasefile(BaseModel):
    archetype: str
    victim_persona: str
    operator_tactic: str
    attack_stage: str
    next_move_prediction: str
    possible_outcome: str
    narrative: str
    immediate_actions: list[str]
    campaign_signature: list[str]
    mutation_risk: int


class ManipulationVector(BaseModel):
    fear: int
    urgency: int
    authority: int
    greed: int
    trust: int
    confusion: int
    pressure_points: list[dict[str, str]]
    summary: str


class ImpactForecast(BaseModel):
    primary_target: str
    likely_damage: str
    loss_window: str
    intervention_message: str
    safe_alternative: str
    escalation_path: list[str]


class UrlFinding(BaseModel):
    url: str
    reputation: str
    domain_age_days: int | None
    phishing_similarity: str
    notes: list[str]


class AnalyzeResponse(BaseModel):
    id: str
    input: str
    scam_probability: int
    risk_score: int
    risk_level: str
    categories: dict[str, float]
    reasons: list[str]
    patterns: list[str]
    url_findings: list[UrlFinding]
    threat_intel_status: dict[str, str]
    scan_status: str
    ai_provider: str
    ai_model: str
    analysis_mode: str
    highlights: list[str]
    confidence: dict[str, float]
    behavior_signals: dict[str, object]
    threat_casefile: ThreatCasefile
    manipulation_map: ManipulationVector
    impact_forecast: ImpactForecast
    created_at: str


class ScanResponse(BaseModel):
    id: str
    url: str
    scam_probability: int
    risk_score: int
    risk_level: str
    reasons: list[str]
    url_findings: list[UrlFinding]
    threat_intel_status: dict[str, str]
    scan_status: str
    ai_provider: str
    ai_model: str
    highlights: list[str]
    confidence: dict[str, float]
    behavior_signals: dict[str, object]
    threat_casefile: ThreatCasefile
    manipulation_map: ManipulationVector
    impact_forecast: ImpactForecast
    created_at: str
