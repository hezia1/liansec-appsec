"""Identity handling shared by scan submission endpoints."""
from fastapi import HTTPException, Request
from sqlalchemy.orm import Session

from backend.core.auth import verify_api_key
from backend.db.models import User


def authenticate_scan(request: Request, db: Session) -> tuple[str, int | None, str | None]:
    """Authenticate via JWT or API key."""
    api_key = request.headers.get("X-API-Key")
    if api_key:
        result = verify_api_key(api_key, db=db)
        if isinstance(result, dict):
            return (
                f"api-key:{result.get('key_name', '')}",
                result.get("project_id"),
                result.get("created_by"),
            )
        if result:
            return ("api-key", None, None)

    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        from backend.core.auth import decode_token
        payload = decode_token(auth[7:])
        return (payload.get("sub", "unknown"), None, None)

    raise HTTPException(status_code=401, detail="Not authenticated")


def resolve_actor_user(
    request: Request,
    db: Session,
    api_key_project_id: int | None,
    api_key_owner: str | None,
) -> User | None:
    """Resolve the authenticated user when the auth method names one."""
    if api_key_owner:
        user = (
            db.query(User)
            .filter_by(username=api_key_owner, is_active=True)
            .first()
        )
        if not user:
            raise HTTPException(status_code=403, detail="API key owner not found")
        return user

    if api_key_project_id is None:
        auth = request.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            from backend.core.auth import decode_token
            payload = decode_token(auth[7:])
            username = payload.get("sub")
            if not username:
                raise HTTPException(status_code=401, detail="Invalid token payload")
            user = (
                db.query(User)
                .filter_by(username=username, is_active=True)
                .first()
            )
            if not user:
                raise HTTPException(status_code=403, detail="User not found")
            return user

    return None
