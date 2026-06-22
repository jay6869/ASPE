"""Celery application instance."""
from celery import Celery
from app.core.config import get_settings

settings = get_settings()

celery_app = Celery(
    "aspe",
    broker=settings.redis_url,
    backend=settings.redis_url,
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    task_track_started=True,
    worker_max_tasks_per_child=50,
)

# Ensure task modules are imported so Celery registers them.
celery_app.autodiscover_tasks(
    [
        "app.ingestors",
        "app.enrichers",
        "app.scorers",
        "app.clustering",
        "app.orchestrators",
    ]
)
