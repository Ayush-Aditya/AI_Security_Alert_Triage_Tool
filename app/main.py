import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.config import get_settings
from app.db.init_db import init_db
from app.api import alerts, clusters, playbooks, metrics

settings = get_settings()

logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("starting up — initializing database")
    await init_db()
    logger.info("database ready")
    yield
    logger.info("shutting down")


app = FastAPI(
    title="Security Alert Triage API",
    description="NLP-powered security alert clustering and OWASP remediation mapping.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_allow_origins,
    allow_credentials=settings.cors_allow_credentials,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(alerts.router)
app.include_router(clusters.router)
app.include_router(playbooks.router)
app.include_router(metrics.router)


@app.get("/health")
async def health():
    return {"status": "ok"}
