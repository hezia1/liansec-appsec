"""Shared validation for creating and editing skills."""
from fastapi import HTTPException


def validate_skill_metadata(
    purposes: list[str],
    categories: list[str],
    agent_target_types: list[str],
) -> None:
    if not purposes:
        raise HTTPException(
            status_code=400,
            detail="purposes must include at least one value",
        )
    if not categories:
        raise HTTPException(
            status_code=400,
            detail="categories must include at least one value",
        )
    if "agent_scan" in purposes and not agent_target_types:
        raise HTTPException(
            status_code=400,
            detail=(
                "agent_target_types is required when purposes includes "
                "agent_scan"
            ),
        )
