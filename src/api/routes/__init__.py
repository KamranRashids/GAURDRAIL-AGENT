from src.api.routes.fraud import router as fraud_router
from src.api.routes.governance import router as governance_router
from src.api.routes.compliance import router as compliance_router
from src.api.routes.human_review import router as human_review_router
from src.api.routes.audit import router as audit_router

__all__ = [
    "fraud_router",
    "governance_router",
    "compliance_router",
    "human_review_router",
    "audit_router",
]
