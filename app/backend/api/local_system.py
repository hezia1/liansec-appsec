"""Local edition administration and model integration preparation."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user, require_role
from backend.core.database import get_db
from backend.core.local_edition import capabilities
from backend.core.ai_runtime import ai_state
from backend.db.models import User, LocalUsageEvent
from backend.services.ai_channels import (
    ChannelConfiguration, ModelMode, channel_state, connections_state,
    save_channel, probe_channel, write_settings,
)

router = APIRouter(prefix="/api/system", tags=["local-system"])






@router.get("/ai/channels")
def ai_channels(user: User = Depends(require_role("admin"))):
    return connections_state()


@router.get("/ai/channels/{channel}")
def ai_channel(channel: str, user: User = Depends(require_role("admin"))):
    return channel_state(channel)


@router.put("/ai/channels/{channel}")
def save_ai_channel(channel: str, body: ChannelConfiguration, db: Session = Depends(get_db),
                    user: User = Depends(require_role("admin"))):
    return save_channel(channel, body, db, user)


@router.post("/ai/channels/{channel}/probe")
async def ai_channel_probe(channel: str, user: User = Depends(require_role("admin"))):
    return await probe_channel(channel)


@router.put("/ai/mode")
def save_ai_mode(body: ModelMode, db: Session = Depends(get_db),
                 user: User = Depends(require_role("admin"))):
    if body.mode not in ("disabled", "external"):
        raise HTTPException(400, "Unknown model mode")
    write_settings(db, user, {"local_ai_mode": body.mode}, "local.ai.mode", {"mode": body.mode})
    return {"saved": True, "network_request_made": False, **connections_state()}


@router.get("/edition")
def edition(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return {**capabilities(db), "excluded_modules": ["vuln_master"], "ai": ai_state()}


@router.get("/readiness")
def readiness(user: User = Depends(require_role("admin"))):
    from backend.tools import tool_registry
    import shutil
    return {"edition": "local", "ai": ai_state(), "excluded_modules": ["vuln_master"],
            "api_tools": tool_registry.list_available(),
            "docker_cli": bool(shutil.which("docker")),
            "note": "API tool availability does not establish Worker tool availability"}












@router.get("/usage")
def usage(db: Session = Depends(get_db), user: User = Depends(require_role("admin"))):
    from sqlalchemy import func
    rows = db.query(LocalUsageEvent.module, func.sum(LocalUsageEvent.delta)).group_by(LocalUsageEvent.module).all()
    return {"commercial_quota": False, "usage": {module: int(count) for module, count in rows}}
