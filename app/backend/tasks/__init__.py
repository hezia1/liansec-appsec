"""Celery task definitions."""

# Import tasks so Celery autodiscover finds them
from backend.tasks.scan_task import execute_scan_task  # noqa: F401
from backend.tasks.skill_creation_task import create_skill_task  # noqa: F401
from backend.tasks.sbom_task import generate_sbom_task  # noqa: F401
from backend.tasks.sca_denoise_task import sca_ai_denoise_task  # noqa: F401
from backend.tasks.report_analyze_task import report_analyze_task  # noqa: F401
from backend.tasks.upgrade_plan_task import upgrade_plan_task  # noqa: F401
from backend.tasks import graph_task  # noqa: F401
from backend.tasks.chain_task import analyze_attack_chains_task  # noqa: F401
from backend.tasks.agent_scan_task import execute_agent_scan_task  # noqa: F401
from backend.tasks.batch_task import batch_orchestrator_task  # noqa: F401
from backend.tasks.pr_webhook_throttle_task import pr_webhook_throttle_evaluation_task  # noqa: F401
from backend.tasks.scan_effect_task import deliver_scan_effect_task  # noqa: F401
from backend.tasks.grc_callback_task import (  # noqa: F401
    deliver_grc_callback_task,
)
from backend.tasks.grype_db_task import (  # noqa: F401
    get_grype_db_status_task,
    update_grype_db_task,
)
from backend.tasks.src_report_task import src_report_parse_task, src_report_submit_task  # noqa: F401
from backend.tasks.periodic_task import periodic_execution_task, periodic_execution_continue_task  # noqa: F401
