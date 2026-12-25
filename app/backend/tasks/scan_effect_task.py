"""Celery tasks for durable scan effect delivery."""

from backend.core.celery_app import celery_app


@celery_app.task(bind=True, name="scan_effect.deliver", max_retries=1)
def deliver_scan_effect_task(self, effect_id: int):
    from backend.services.scan_effects import deliver_scan_effect

    return deliver_scan_effect(effect_id)

