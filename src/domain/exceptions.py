from __future__ import annotations

from typing import Any, Dict, List, Optional


class GaurdRailException(Exception):
    """Base exception for all GaurdRail Agent exceptions."""

    def __init__(
        self,
        message: str,
        code: str = "INTERNAL_ERROR",
        status_code: int = 500,
        details: Optional[Dict[str, Any]] = None,
    ):
        self.message = message
        self.code = code
        self.status_code = status_code
        self.details = details or {}
        super().__init__(self.message)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "error": self.code,
            "message": self.message,
            "status_code": self.status_code,
            "details": self.details,
        }


class ValidationError(GaurdRailException):
    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(message, code="VALIDATION_ERROR", status_code=422, details=details)


class AuthenticationError(GaurdRailException):
    def __init__(self, message: str = "Authentication failed"):
        super().__init__(message, code="AUTHENTICATION_ERROR", status_code=401)


class AuthorizationError(GaurdRailException):
    def __init__(self, message: str = "Insufficient permissions"):
        super().__init__(message, code="AUTHORIZATION_ERROR", status_code=403)


class RateLimitError(GaurdRailException):
    def __init__(self, message: str = "Rate limit exceeded"):
        super().__init__(message, code="RATE_LIMIT_ERROR", status_code=429)


class GuardrailViolationError(GaurdRailException):
    def __init__(
        self,
        message: str,
        violations: Optional[List[str]] = None,
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(
            message,
            code="GUARDRAIL_VIOLATION",
            status_code=400,
            details={"violations": violations or [], **(details or {})},
        )


class ComplianceViolationError(GaurdRailException):
    def __init__(
        self,
        message: str,
        policy_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(
            message,
            code="COMPLIANCE_VIOLATION",
            status_code=403,
            details={"policy_id": policy_id, **(details or {})},
        )


class PolicyViolationError(GaurdRailException):
    def __init__(
        self,
        message: str,
        policy_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(
            message,
            code="POLICY_VIOLATION",
            status_code=403,
            details={"policy_id": policy_id, **(details or {})},
        )


class PrivacyViolationError(GaurdRailException):
    def __init__(self, message: str, pii_types: Optional[List[str]] = None):
        super().__init__(
            message,
            code="PRIVACY_VIOLATION",
            status_code=400,
            details={"pii_types": pii_types or []},
        )


class AgentExecutionError(GaurdRailException):
    def __init__(self, message: str, agent_type: Optional[str] = None):
        super().__init__(
            message,
            code="AGENT_EXECUTION_ERROR",
            status_code=500,
            details={"agent_type": agent_type},
        )


class HumanReviewTimeoutError(GaurdRailException):
    def __init__(self, case_id: str):
        super().__init__(
            f"Human review case {case_id} has timed out",
            code="HUMAN_REVIEW_TIMEOUT",
            status_code=408,
            details={"case_id": case_id},
        )


class AuditLogError(GaurdRailException):
    def __init__(self, message: str = "Failed to write audit log"):
        super().__init__(message, code="AUDIT_LOG_ERROR", status_code=500)


class ConfigurationError(GaurdRailException):
    def __init__(self, message: str):
        super().__init__(message, code="CONFIGURATION_ERROR", status_code=500)


class ResourceNotFoundError(GaurdRailException):
    def __init__(self, resource: str, resource_id: str):
        super().__init__(
            f"{resource} not found: {resource_id}",
            code="RESOURCE_NOT_FOUND",
            status_code=404,
            details={"resource": resource, "resource_id": resource_id},
        )
