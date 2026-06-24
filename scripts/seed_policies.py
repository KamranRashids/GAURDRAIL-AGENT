from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone

from src.config import settings
from src.domain.enums import PolicyType, PolicyStatus
from src.domain.models import PolicyRule
from src.services.policy.policy_engine import PolicyEngine
from src.services.policy.policy_rag import PolicyRAGService
from src.services.policy.policy_embeddings import EmbeddingService

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

SEED_POLICIES = [
    PolicyRule(
        policy_id="fraud-high-amount",
        policy_type=PolicyType.FRAUD,
        name="High Amount Transaction",
        description="Blocks transactions exceeding $10,000 from high-risk merchants",
        version="1.0.0",
        status=PolicyStatus.ACTIVE,
        conditions={
            "logic": "AND",
            "rules": {"amount": {"min": 10000}, "merchant_id": {"neq": "trusted"}},
        },
        actions={"decision": "HUMAN_REVIEW", "violation_type": "high_amount", "severity": "HIGH"},
        priority=80,
        content="Transactions over $10,000 from non-trusted merchants must be reviewed.",
    ),
    PolicyRule(
        policy_id="fraud-velocity",
        policy_type=PolicyType.FRAUD,
        name="Velocity Check",
        description="Blocks rapid successive transactions from same user",
        version="1.0.0",
        status=PolicyStatus.ACTIVE,
        conditions={
            "logic": "AND",
            "rules": {"transaction_count_1h": {"min": 5}},
        },
        actions={"decision": "BLOCK", "violation_type": "velocity_anomaly", "severity": "HIGH"},
        priority=90,
        content="More than 5 transactions per hour from the same user will be blocked.",
    ),
    PolicyRule(
        policy_id="fraud-new-device",
        policy_type=PolicyType.FRAUD,
        name="New Device High Value",
        description="Flags high-value transactions from new devices",
        version="1.0.0",
        status=PolicyStatus.ACTIVE,
        conditions={
            "logic": "AND",
            "rules": {"amount": {"min": 1000}, "is_new_device": {"eq": True}},
        },
        actions={"decision": "HUMAN_REVIEW", "violation_type": "new_device_high_value", "severity": "MEDIUM"},
        priority=60,
        content="Transactions over $1,000 from a new device require human review.",
    ),
    PolicyRule(
        policy_id="fraud-vpn-transaction",
        policy_type=PolicyType.FRAUD,
        name="VPN Transaction",
        description="Flags transactions originating from VPN/proxy IPs",
        version="1.0.0",
        status=PolicyStatus.ACTIVE,
        conditions={
            "logic": "AND",
            "rules": {"is_vpn": {"eq": True}, "amount": {"min": 500}},
        },
        actions={"decision": "BLOCK", "violation_type": "vpn_transaction", "severity": "HIGH"},
        priority=85,
        content="Transactions over $500 from VPN/proxy IPs will be blocked.",
    ),
    PolicyRule(
        policy_id="privacy-pii-email",
        policy_type=PolicyType.PRIVACY,
        name="PII Email Protection",
        description="Redacts email addresses from all outputs",
        version="1.0.0",
        status=PolicyStatus.ACTIVE,
        conditions={"logic": "AND", "rules": {}},
        actions={"decision": "REDACT", "violation_type": "pii_exposure", "severity": "MEDIUM", "pii_type": "email"},
        priority=100,
        content="Email addresses must be redacted from all AI-generated outputs.",
    ),
    PolicyRule(
        policy_id="regulatory-gdpr",
        policy_type=PolicyType.REGULATORY,
        name="GDPR Compliance",
        description="Ensures GDPR compliance for EU transactions",
        version="1.0.0",
        status=PolicyStatus.ACTIVE,
        conditions={
            "logic": "AND",
            "rules": {"jurisdiction": {"eq": "EU"}},
        },
        actions={"decision": "HUMAN_REVIEW", "violation_type": "gdpr_required", "severity": "CRITICAL"},
        priority=100,
        jurisdiction="EU",
        content="All EU transactions must comply with GDPR data protection requirements.",
    ),
    PolicyRule(
        policy_id="security-command-injection",
        policy_type=PolicyType.SECURITY,
        name="Command Injection Protection",
        description="Blocks requests containing command injection attempts",
        version="1.0.0",
        status=PolicyStatus.ACTIVE,
        conditions={"logic": "AND", "rules": {"has_command_injection": {"eq": True}}},
        actions={"decision": "BLOCK", "violation_type": "security_threat", "severity": "CRITICAL"},
        priority=100,
        content="Requests containing command injection patterns will be blocked immediately.",
    ),
    PolicyRule(
        policy_id="fairness-age-bias",
        policy_type=PolicyType.FAIRNESS,
        name="Age Bias Prevention",
        description="Monitors and prevents age-based discrimination",
        version="1.0.0",
        status=PolicyStatus.ACTIVE,
        conditions={"logic": "AND", "rules": {"age": {"in": [18, 19, 20, 21, 22, 23, 24, 65, 66, 67, 68, 69, 70]}}},
        actions={"decision": "HUMAN_REVIEW", "violation_type": "potential_age_bias", "severity": "MEDIUM"},
        priority=50,
        content="Young (18-24) and elderly (65+) transactions should be monitored for bias.",
    ),
    PolicyRule(
        policy_id="human-review-high-confidence",
        policy_type=PolicyType.HUMAN_REVIEW,
        name="Low Confidence Review",
        description="Requires human review when model confidence is low",
        version="1.0.0",
        status=PolicyStatus.ACTIVE,
        conditions={"logic": "AND", "rules": {"confidence": {"max": 0.6}}},
        actions={"decision": "HUMAN_REVIEW", "violation_type": "low_confidence", "severity": "MEDIUM"},
        priority=70,
        content="Decisions with confidence below 60% require human review.",
    ),
    PolicyRule(
        policy_id="governance-risk-escalation",
        policy_type=PolicyType.GOVERNANCE,
        name="High Risk Escalation",
        description="Automatically escalates high-risk decisions",
        version="1.0.0",
        status=PolicyStatus.ACTIVE,
        conditions={"logic": "AND", "rules": {"risk_score": {"min": 85}}},
        actions={"decision": "ESCALATE", "violation_type": "high_risk_escalation", "severity": "CRITICAL"},
        priority=95,
        content="Risk scores above 85 trigger automatic escalation.",
    ),
]


async def main():
    logger.info("Seeding policies...")

    engine = PolicyEngine()

    for policy in SEED_POLICIES:
        try:
            await engine.create_policy(policy)
            logger.info("  Created policy: %s (%s)", policy.policy_id, policy.name)
        except Exception as e:
            logger.error("  Failed to create policy %s: %s", policy.policy_id, e)

    logger.info("Policy seeding complete. %d policies loaded.", len(SEED_POLICIES))

    try:
        embedding_service = EmbeddingService()
        rag_service = PolicyRAGService(embedding_service=embedding_service)

        for policy in SEED_POLICIES:
            try:
                from src.domain.models import PolicyDocument
                doc = PolicyDocument(
                    policy_type=policy.policy_type,
                    title=policy.name,
                    content=policy.content or policy.description,
                    version=policy.version,
                    jurisdiction=policy.jurisdiction,
                    tags=[policy.policy_type.value, policy.policy_id],
                    metadata={"policy_id": policy.policy_id, "conditions": policy.conditions},
                )
                await rag_service.index_document(doc)
                logger.info("  Ingested to RAG: %s", policy.policy_id)
            except Exception as e:
                logger.warning("  RAG ingest skipped for %s: %s", policy.policy_id, e)
    except Exception as e:
        logger.warning("RAG seeding skipped (Qdrant may not be available): %s", e)

    logger.info("Done.")


if __name__ == "__main__":
    asyncio.run(main())
