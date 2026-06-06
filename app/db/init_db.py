import logging
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.db.session import engine, Base, async_session_factory
from app.models.orm import RemediationPlaybook
from app.engine.playbooks import OWASP_PLAYBOOKS

logger = logging.getLogger(__name__)


async def create_tables():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    logger.info("database tables created")


async def seed_playbooks():
    async with async_session_factory() as session:
        result = await session.execute(
            select(RemediationPlaybook).limit(1)
        )
        if result.scalar_one_or_none() is not None:
            logger.info("playbooks already seeded, skipping")
            return

        for pb_data in OWASP_PLAYBOOKS:
            playbook = RemediationPlaybook(
                owasp_category=pb_data["owasp_category"],
                title=pb_data["title"],
                description=pb_data["description"],
                steps=pb_data["steps"],
                references=pb_data.get("references", []),
            )
            session.add(playbook)

        await session.commit()
        logger.info("seeded %d OWASP playbooks", len(OWASP_PLAYBOOKS))


async def init_db():
    await create_tables()
    await seed_playbooks()
