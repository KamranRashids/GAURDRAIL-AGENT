from __future__ import annotations

import os
from enum import Enum
from typing import List, Optional
from pydantic_settings import BaseSettings
from pydantic import Field, field_validator


class Environment(str, Enum):
    DEVELOPMENT = "development"
    STAGING = "staging"
    PRODUCTION = "production"
    TESTING = "testing"


class LogLevel(str, Enum):
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


class Settings(BaseSettings):
    environment: Environment = Environment.DEVELOPMENT
    log_level: LogLevel = LogLevel.INFO
    debug: bool = False

    app_name: str = "GaurdRail Agent"
    app_version: str = "1.0.0"
    api_prefix: str = "/api/v1"
    cors_origins: List[str] = ["*"]

    secret_key: str = Field(default="change-me-in-production", alias="SECRET_KEY")
    jwt_algorithm: str = "HS256"
    jwt_expiration_minutes: int = 60
    jwt_refresh_expiration_days: int = 7

    database_url: str = Field(
        default="sqlite+aiosqlite:///./gaurdrail.db",
        alias="DATABASE_URL",
    )
    database_echo: bool = False
    database_pool_size: int = 10
    database_max_overflow: int = 20

    redis_url: str = Field(default="redis://localhost:6379/0", alias="REDIS_URL")
    redis_ttl_default: int = 3600

    qdrant_url: str = Field(default="http://localhost:6333", alias="QDRANT_URL")
    qdrant_collection_policies: str = "governance_policies"
    qdrant_collection_audit: str = "audit_trail"
    qdrant_vector_size: int = 384
    qdrant_replication_factor: int = 2

    openai_api_key: Optional[str] = Field(default=None, alias="OPENAI_API_KEY")
    openai_model: str = "gpt-4-turbo"
    openai_embedding_model: str = "text-embedding-3-small"
    openai_temperature: float = 0.1
    openai_max_tokens: int = 4096

    compliance_risk_threshold_approve: float = 70.0
    compliance_risk_threshold_review: float = 89.0
    compliance_risk_threshold_block: float = 90.0
    compliance_confidence_threshold: float = 0.7
    compliance_min_confidence_for_auto: float = 0.85

    human_review_queue_size: int = 100
    human_review_timeout_minutes: int = 30
    human_review_escalation_levels: int = 3

    fairness_bias_threshold: float = 0.1
    fairness_monitor_interval_seconds: int = 3600
    fairness_protected_attributes: List[str] = ["age", "gender", "race", "nationality"]

    audit_log_immutable: bool = True
    audit_log_retention_days: int = 365
    audit_log_encryption_enabled: bool = True

    rate_limit_per_minute: int = 100
    rate_limit_per_hour: int = 1000

    max_request_size_bytes: int = 1_048_576
    request_timeout_seconds: int = 30

    guardrail_enable_input: bool = True
    guardrail_enable_output: bool = True
    guardrail_enable_privacy: bool = True
    guardrail_enable_prompt_injection: bool = True
    guardrail_enable_jailbreak: bool = True
    guardrail_enable_secret_detection: bool = True

    policy_auto_reload_seconds: int = 300
    policy_default_version: str = "1.0.0"
    policy_rag_top_k: int = 5
    policy_rag_min_score: float = 0.7

    monitoring_enable_metrics: bool = True
    monitoring_enable_tracing: bool = True
    monitoring_metrics_port: int = 9090
    monitoring_service_name: str = "gaurdrail-agent"

    @field_validator("compliance_risk_threshold_block")
    @classmethod
    def validate_thresholds(cls, v: float, info) -> float:
        approve = info.data.get("compliance_risk_threshold_approve", 70.0)
        review = info.data.get("compliance_risk_threshold_review", 89.0)
        if not (0 <= approve < review < v <= 100):
            raise ValueError(
                f"Thresholds must satisfy: 0 <= approve ({approve}) < review ({review}) < block ({v}) <= 100"
            )
        return v

    @property
    def is_production(self) -> bool:
        return self.environment == Environment.PRODUCTION

    @property
    def is_testing(self) -> bool:
        return self.environment == Environment.TESTING

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        case_sensitive = False


settings = Settings()
