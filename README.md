# GaurdRail Agent

AI Governance, Compliance, and Guardrail Framework for Agentic Fraud Scoring Systems.

## Architecture Overview

```
User Request
    │
    ▼
┌─────────────────────────────────────────────────────┐
│              Validation Service                      │
└─────────────────────────────────────────────────────┘
    │
    ▼
┌─────────────────────────────────────────────────────┐
│           Input Guardrail (Compliance Agent)         │
│  • Prompt Injection  • Jailbreak  • Role Override   │
│  • SQL Injection     • XSS        • Command Inj.    │
│  • Secret Detection  • Malicious Payloads           │
│  • Privacy Classification & Redaction               │
│        ┌──────┐                                     │
│        │REJECT│ ◄─── if malicious                   │
│        └──────┘                                     │
└─────────────────────────────────────────────────────┘
    │ (allowed)
    ▼
┌─────────────────────────────────────────────────────┐
│              Agent Pipeline                          │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐          │
│  │  Device   │  │ Behavior │  │ Network  │          │
│  │   Agent   │  │  Agent   │  │  Agent   │          │
│  └──────────┘  └──────────┘  └──────────┘          │
│  ┌──────────┐  ┌──────────┐                         │
│  │Transact. │  │Behavioral│                         │
│  │  Agent   │  │  Agent   │                         │
│  └──────────┘  └──────────┘                         │
└─────────────────────────────────────────────────────┘
    │
    ▼
┌─────────────────────────────────────────────────────┐
│              Orchestrator Agent                      │
│         (Aggregates risk scores)                     │
└─────────────────────────────────────────────────────┘
    │
    ▼
┌─────────────────────────────────────────────────────┐
│         ★ Compliance & Guardrail Agent ★            │
│         (Final Authority for ALL Decisions)          │
│                                                      │
│  1. Policy Retrieval (RAG)  ───► Qdrant             │
│  2. Compliance Checking     ───► Policy Engine      │
│  3. Fairness Evaluation     ───► Fairness Service   │
│  4. Governance Decision     ───► Threshold Rules    │
│  5. Human-in-the-Loop       ───► Review Queue      │
│  6. Explainability          ───► Audit Trail        │
│  7. Output Guardrails       ───► Safety Check       │
│                                                      │
│        ┌──────────┐  ┌──────────┐  ┌──────────┐    │
│        │ APPROVE  │  │  BLOCK   │  │ HUMAN    │    │
│        │          │  │          │  │ REVIEW   │    │
│        └──────────┘  └──────────┘  └──────────┘    │
│        ┌──────────┐  ┌──────────┐                   │
│        │ESCALATE  │  │  REJECT  │                   │
│        └──────────┘  └──────────┘                   │
└─────────────────────────────────────────────────────┘
    │
    ▼
┌─────────────────────────────────────────────────────┐
│         Response + Explainability Report             │
│         + Audit Log (Immutable Chain)                │
└─────────────────────────────────────────────────────┘
```

## Project Structure

```
gaurdrail_agent/
├── src/
│   ├── domain/           # Entities, Value Objects, Enums, Events
│   ├── ports/            # Abstract interfaces (ports/adapters)
│   ├── services/
│   │   ├── guardrails/   # Input, Output, Privacy guardrails
│   │   ├── compliance/   # Compliance engine, Fairness, Explainability, HITL
│   │   ├── policy/       # Policy engine, RAG service, Embeddings
│   │   ├── audit/        # Immutable audit trail, Structured logging
│   │   └── monitoring/   # Metrics (Prometheus), Tracing (OpenTelemetry)
│   ├── agents/           # Device, Behavior, Network, Transaction,
│   │                     # Behavioral, Orchestrator, Compliance
│   ├── api/              # FastAPI app, Routes, Middleware, Dependencies
│   └── infrastructure/   # Database, Qdrant, Redis, Logging
├── tests/
│   ├── unit/             # 131 unit tests (all passing)
│   ├── integration/      # API and pipeline integration tests
│   └── e2e/              # End-to-end fraud scoring tests
├── scripts/              # Seed policies, Init DB, Migrations
├── policies/             # Policy document storage
├── Dockerfile
├── docker-compose.yml
└── pyproject.toml
```

## Key Components

### Compliance & Guardrail Agent
The central governance authority that:
- Validates all inputs through 9 guardrail check types
- Retrieves relevant policies from Qdrant via RAG
- Evaluates compliance against active policies
- Checks for AI bias and fairness issues
- Makes final governance decision based on configurable risk thresholds
- Creates human review cases when needed
- Generates explainability reports for every decision
- Validates all outputs for safety and compliance
- Logs everything to an immutable audit trail

### Risk Thresholds (Configurable)
| Risk Score | Decision     |
|------------|-------------|
| < 70       | APPROVE     |
| 70 - 89    | HUMAN REVIEW|
| >= 90      | BLOCK       |

### Guardrail Checks
- **Input**: Prompt injection, jailbreak, role override, system prompt extraction, SQL injection, XSS, command injection, malicious payloads, secret leakage
- **Privacy**: Email, phone, credit card, SSN, CNIC, passport, bank account, address, DOB, IP, credentials
- **Output**: Safety, policy compliance, data leakage, hallucination risk, regulatory compliance

### Audit Trail
- SHA-256 hash-chained immutable log entries
- Each entry links to the previous via `previous_hash`
- Full chain integrity verification
- Supports regulatory audit requirements

## Quick Start

```bash
# Install
pip install -e ".[dev]"

# Run tests
pytest tests/unit/ -v

# Seed policies
python scripts/seed_policies.py

# Start API
uvicorn src.main:app --reload

# Docker
docker-compose up -d
```

## API Endpoints

### Fraud Scoring
- `POST /api/v1/fraud/score` - End-to-end fraud scoring
- `POST /api/v1/fraud/validate` - Validate request only
- `GET /api/v1/fraud/status/{request_id}` - Request status

### Governance
- `POST /api/v1/governance/evaluate` - Evaluate compliance decision
- `POST /api/v1/governance/explain` - Get decision explanation
- `GET /api/v1/governance/report` - Governance report

### Compliance
- `POST /api/v1/compliance/check` - Check compliance
- `GET /api/v1/compliance/policies` - List policies
- `POST /api/v1/compliance/policies` - Create policy
- `PUT /api/v1/compliance/policies/{id}` - Update policy
- `DELETE /api/v1/compliance/policies/{id}` - Delete policy

### Human Review
- `GET /api/v1/human-review/cases` - List review cases
- `GET /api/v1/human-review/cases/{id}` - Get case
- `POST /api/v1/human-review/cases/{id}/assign` - Assign reviewer
- `POST /api/v1/human-review/cases/{id}/review` - Submit review

### Audit
- `GET /api/v1/audit/trail` - Query audit trail
- `GET /api/v1/audit/trail/{request_id}` - Trail for request
- `GET /api/v1/audit/verify` - Verify chain integrity
- `GET /api/v1/audit/report` - Generate audit report

### Infrastructure
- `GET /health` - Health check
- `GET /metrics` - Prometheus metrics

## Tech Stack
- **Framework**: FastAPI, OpenAI Agent SDK
- **Database**: PostgreSQL (async), SQLite (dev)
- **Vector Store**: Qdrant (RAG for policies)
- **Cache**: Redis (rate limiting, sessions)
- **AI**: GPT-4, sentence-transformers (embeddings)
- **Monitoring**: Prometheus, OpenTelemetry
- **Auth**: JWT (HS256)
