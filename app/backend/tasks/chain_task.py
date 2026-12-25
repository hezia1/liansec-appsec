"""Celery task for attack chain analysis (async, not blocking HTTP)."""

import logging

from backend.core.celery_app import celery_app
from backend.core.database import SessionLocal

logger = logging.getLogger(__name__)


@celery_app.task(name="analyze_attack_chains")
def analyze_attack_chains_task(group_id: int, project_ids: list[int]):
    """Run dual-channel attack chain analysis as background task.

    Called from POST /api/groups/{group_id}/attack-chains/analyze.
    Previously ran synchronously, causing 499 client timeouts when
    the LLM discovery channel (claude --print) took >60s.
    """
    db = SessionLocal()
    try:
        from backend.services.chain_analyzer import ChainAnalyzer
        from backend.services.group_aggregator import GroupAggregator

        result = ChainAnalyzer(db).analyze(group_id, project_ids)
        GroupAggregator(db).save_snapshot(group_id, "attack_chains", result)

        logger.info(
            "Attack chain analysis complete for group %d: %d chains found",
            group_id, len(result),
        )
        return {"status": "ok", "chains": len(result)}

    except Exception as e:
        logger.error("Attack chain analysis failed for group %d: %s", group_id, e)
        return {"status": "error", "error": str(e)}
    finally:
        db.close()
