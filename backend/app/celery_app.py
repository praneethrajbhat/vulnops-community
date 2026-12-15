from celery import Celery
from celery.schedules import crontab
from app.config import get_settings

_settings = get_settings()

celery = Celery(
    "vulnops",
    broker=_settings.CELERY_BROKER_URL,
    backend=_settings.CELERY_RESULT_BACKEND,
    include=[
        "app.tasks.retention_tasks",
        "app.tasks.csv_tasks",
        "app.tasks.vm_tasks",
        "app.tasks.vm_integration_tasks",
    ],
)


celery.conf.beat_schedule = {
    "vm-integration-dispatch": {
        "task": "vm_integration.dispatch",
        "schedule": crontab(minute="*/2"),
    },
    "vm-cleanup-stale-batches": {
        "task": "vm.cleanup_stale_batches",
        "schedule": crontab(hour=4, minute=0),
    },
    "purge-expired-csv-files": {
        "task": "retention.purge_expired_csv_files",
        "schedule": crontab(hour=3, minute=0),
    },
    "hard-delete-expired-soft-deletes": {
        "task": "retention.hard_delete_expired_soft_deletes",
        "schedule": crontab(hour=3, minute=30),
    },
}
celery.conf.timezone = "UTC"
celery.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    result_expires=3600,
    task_track_started=True,
    worker_prefetch_multiplier=1,
)
