import logging
import numpy as np
from sentence_transformers import SentenceTransformer
from app.config import get_settings

logger = logging.getLogger(__name__)

_model_instance = None


def _get_model() -> SentenceTransformer:
    global _model_instance
    if _model_instance is None:
        settings = get_settings()
        logger.info("loading embedding model: %s", settings.embedding_model)
        _model_instance = SentenceTransformer(settings.embedding_model)
        logger.info("model loaded")
    return _model_instance


def encode_texts(texts: list[str]) -> np.ndarray:
    model = _get_model()
    settings = get_settings()
    embeddings = model.encode(
        texts,
        batch_size=settings.embedding_batch_size,
        show_progress_bar=False,
        normalize_embeddings=True,
    )
    return np.array(embeddings)


def encode_single(text: str) -> np.ndarray:
    model = _get_model()
    vec = model.encode(text, normalize_embeddings=True)
    return np.array(vec)
