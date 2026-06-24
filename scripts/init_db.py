from __future__ import annotations

import asyncio
import logging

from src.infrastructure.database.connection import db_manager
from src.infrastructure.database.models import SQLAuditEntry, SQLPolicyRule, SQLHumanReviewCase, SQLFraudRequest, SQLFraudResponse

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


async def main():
    logger.info("Initializing database...")

    await db_manager.startup()

    async with db_manager.get_session() as session:
        async with session.begin():
            await session.run_sync(SQLAuditEntry.metadata.create_all)

    logger.info("Database tables created successfully.")
    await db_manager.shutdown()
    logger.info("Done.")


if __name__ == "__main__":
    asyncio.run(main())
