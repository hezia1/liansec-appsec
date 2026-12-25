"""Deterministic plan/execute orchestration over ProjectFacts."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from sqlalchemy.orm import Session

from backend.services.plan_execute.system_prompt import (
    build_plan_execute_prompt,
)
from backend.services.project_facts import build_blackboard


class ReplanDecision(str, Enum):
    CONTINUE = "continue"
    REPLAN = "replan"
    COMPLETE = "complete"


@dataclass(frozen=True)
class PlanStep:
    action: str
    rationale: str
    fact_keys: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class PlanExecuteResult:
    goal: str
    steps: list[PlanStep]
    replan_decisions: list[ReplanDecision]
    prompt_preview: str


class PlanExecuteOrchestrator:
    """Deterministic orchestrator for tested SRC plan/execute decisions."""

    def __init__(self, db: Session, project_id: int):
        self.db = db
        self.project_id = project_id

    def run(self, *, initial_goal: str) -> PlanExecuteResult:
        blackboard = build_blackboard(self.db, self.project_id)
        facts = blackboard["facts"]
        confirmed = [
            fact
            for fact in facts
            if fact.get("confidence") == "confirmed"
            and fact.get("confidence") != "deprecated"
        ]
        steps = [
            PlanStep(
                action="inspect_blackboard",
                rationale="Read project-scoped facts before selecting work.",
                fact_keys=[fact["key"] for fact in facts],
            )
        ]
        decisions: list[ReplanDecision] = []
        if not confirmed:
            steps.append(
                PlanStep(
                    action="request_more_evidence",
                    rationale=(
                        "No confirmed project facts are available for the "
                        "goal."
                    ),
                )
            )
            decisions.append(ReplanDecision.REPLAN)
        elif _goal_is_satisfied(initial_goal, confirmed):
            steps.append(
                PlanStep(
                    action="summarize_result",
                    rationale="Confirmed facts are sufficient for the goal.",
                    fact_keys=[fact["key"] for fact in confirmed],
                )
            )
            decisions.append(ReplanDecision.COMPLETE)
        else:
            steps.append(
                PlanStep(
                    action="execute_next_probe",
                    rationale=(
                        "Confirmed facts exist, but more execution is needed "
                        "to satisfy the goal."
                    ),
                    fact_keys=[fact["key"] for fact in confirmed],
                )
            )
            decisions.append(ReplanDecision.CONTINUE)

        return PlanExecuteResult(
            goal=initial_goal,
            steps=steps,
            replan_decisions=decisions,
            prompt_preview=build_plan_execute_prompt(
                goal=initial_goal,
                blackboard=blackboard,
            ),
        )


def _goal_is_satisfied(goal: str, confirmed_facts: list[dict]) -> bool:
    goal_terms = {
        term
        for term in (goal or "").lower().replace("-", " ").split()
        if len(term) > 3
    }
    if not goal_terms:
        return False
    fact_text = " ".join(
        (
            f"{fact.get('key', '')} {fact.get('summary', '')} "
            f"{fact.get('body', '')}"
        )
        for fact in confirmed_facts
    ).lower()
    return bool(goal_terms & set(fact_text.replace("-", " ").split()))
