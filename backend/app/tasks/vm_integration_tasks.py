"""Celery entry points. Broker payloads carry only internal job identifiers."""
from app.celery_app import celery
from app.database import SessionLocal
from app.services.vm import integration_jobs


@celery.task(name="vm_integration.run", ignore_result=True, soft_time_limit=100, time_limit=120)
def run_integration(job_id: str):
    with SessionLocal() as db:
        integration_jobs.run(db, job_id)


@celery.task(name="vm_integration.dispatch", ignore_result=True)
def dispatch():
    with SessionLocal() as db:
        ready = integration_jobs.collect_dispatch(db)
    for job_id in ready:
        run_integration.delay(job_id)
