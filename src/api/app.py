import logging
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from prometheus_client import generate_latest, CONTENT_TYPE_LATEST
from starlette.responses import Response

from src.config import settings
from src.domain.exceptions import (
    GaurdRailException,
    ValidationError,
    AuthenticationError,
    AuthorizationError,
    RateLimitError,
    GuardrailViolationError,
    ComplianceViolationError,
    PolicyViolationError,
    PrivacyViolationError,
    AgentExecutionError,
    HumanReviewTimeoutError,
    AuditLogError,
    ResourceNotFoundError,
)
from src.api.middleware import (
    RequestIDMiddleware,
    TimingMiddleware,
    ErrorHandlerMiddleware,
    RateLimitMiddleware,
    LoggingMiddleware,
    SecurityHeadersMiddleware,
)
from src.api.routes import (
    fraud_router,
    governance_router,
    compliance_router,
    human_review_router,
    audit_router,
)

logger = logging.getLogger(__name__)

_websocket_clients: set[WebSocket] = set()


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator:
    logger.info("Starting GaurdRail Agent API server")
    try:
        from src.infrastructure.database.connection import init_db
        await init_db()
        logger.info("Database initialized")
    except Exception as e:
        logger.warning("Database initialization skipped: %s", e)
    try:
        from src.services.policy.policy_engine import PolicyEngine
        engine = PolicyEngine()
        await engine.start()
        app.state.policy_engine = engine
        logger.info("Policy engine started")
    except Exception as e:
        logger.warning("Policy engine start skipped: %s", e)
    try:
        from src.infrastructure.qdrant.client import QdrantClientWrapper
        qdrant = QdrantClientWrapper()
        await qdrant.initialize()
        app.state.qdrant = qdrant
        logger.info("Qdrant initialized")
    except Exception as e:
        logger.warning("Qdrant initialization skipped: %s", e)
    try:
        from src.infrastructure.redis.client import RedisClient
        redis = RedisClient()
        app.state.redis = redis
        logger.info("Redis initialized")
    except Exception as e:
        logger.warning("Redis initialization skipped: %s", e)
    yield
    logger.info("Shutting down GaurdRail Agent API server")
    for ws in set(_websocket_clients):
        try:
            await ws.close()
        except Exception:
            pass
    _websocket_clients.clear()


def create_app() -> FastAPI:
    app = FastAPI(
        title="GaurdRail Agent - AI Governance & Compliance",
        description="AI-powered fraud detection, governance, and compliance platform",
        version=settings.app_version,
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RequestIDMiddleware)
    app.add_middleware(TimingMiddleware)
    app.add_middleware(LoggingMiddleware)
    app.add_middleware(
        RateLimitMiddleware,
        max_requests=settings.rate_limit_per_minute,
        window_seconds=60,
    )
    app.add_middleware(ErrorHandlerMiddleware)

    _register_exception_handlers(app)
    _register_routes(app)
    _register_extra_endpoints(app)

    return app


def _register_exception_handlers(app: FastAPI):
    mapping = {
        ValidationError: 422,
        AuthenticationError: 401,
        AuthorizationError: 403,
        RateLimitError: 429,
        GuardrailViolationError: 400,
        ComplianceViolationError: 403,
        PolicyViolationError: 403,
        PrivacyViolationError: 400,
        AgentExecutionError: 500,
        HumanReviewTimeoutError: 408,
        AuditLogError: 500,
        ResourceNotFoundError: 404,
    }

    for exc_class, status_code in mapping.items():

        @app.exception_handler(exc_class)
        async def _handler(request, exc: GaurdRailException):
            from starlette.responses import JSONResponse
            return JSONResponse(
                status_code=exc.status_code,
                content=exc.to_dict(),
            )

    @app.exception_handler(Exception)
    async def _generic_handler(request, exc):
        logger.exception("Unhandled exception: %s", exc)
        from starlette.responses import JSONResponse
        return JSONResponse(
            status_code=500,
            content={
                "error": "INTERNAL_ERROR",
                "message": "An unexpected error occurred",
                "status_code": 500,
                "details": {},
            },
        )


def _register_routes(app: FastAPI):
    prefix = settings.api_prefix
    app.include_router(fraud_router, prefix=prefix)
    app.include_router(governance_router, prefix=prefix)
    app.include_router(compliance_router, prefix=prefix)
    app.include_router(human_review_router, prefix=prefix)
    app.include_router(audit_router, prefix=prefix)


def _register_extra_endpoints(app: FastAPI):

    @app.get("/health")
    async def health_check():
        return {"status": "healthy", "service": settings.app_name, "version": settings.app_version}

    @app.get("/metrics")
    async def metrics():
        return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)

    @app.websocket("/ws")
    async def websocket_endpoint(websocket: WebSocket):
        await websocket.accept()
        _websocket_clients.add(websocket)
        try:
            while True:
                data = await websocket.receive_text()
                await websocket.send_text(f"Echo: {data}")
        except WebSocketDisconnect:
            _websocket_clients.discard(websocket)
        except Exception:
            _websocket_clients.discard(websocket)


app = create_app()
