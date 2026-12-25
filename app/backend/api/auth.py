"""Authentication API endpoints."""

import hashlib
import json
import logging
import secrets
from base64 import urlsafe_b64encode
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.core.config import config, get_setting
from backend.core.auth import create_token
from backend.core.audit import audit_logger
from backend.core.database import get_db
from backend.core.license_entitlements import check_platform_user_limit
from backend.core.license_errors import LicenseBlocked, as_http_exception
from backend.db.models import User, SSOProvider, ProjectMember, Project

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str
    password: str


class LoginResponse(BaseModel):
    token: str
    username: str
    role: str


# ---------------------------------------------------------------------------
# GET /api/auth/mode — public
# ---------------------------------------------------------------------------

@router.get("/mode")
def get_auth_mode(db: Session = Depends(get_db)):
    """Return current authentication mode + SSO provider public info."""
    mode = config.auth_mode
    result: dict = {"mode": mode}

    if mode in ("oidc", "simple+oidc"):
        provider = db.query(SSOProvider).filter_by(is_active=True).first()
        if provider:
            result["sso_provider"] = {
                "name": provider.name,
                "provider_type": provider.provider_type or "oidc",
            }

    # Backward compat: old keycloak mode → treat as oidc
    if mode == "keycloak":
        result["mode"] = "oidc"
        result["keycloak_config"] = {
            "url": config.KEYCLOAK_URL,
            "realm": config.KEYCLOAK_REALM,
            "client_id": config.KEYCLOAK_CLIENT_ID,
        }

    return result


# ---------------------------------------------------------------------------
# POST /api/auth/login — simple mode
# ---------------------------------------------------------------------------

@router.post("/login", response_model=LoginResponse)
def login(req: LoginRequest, request: Request, db: Session = Depends(get_db)):
    """Simple mode login. Supports super admin + DB users with password_hash."""
    mode = config.auth_mode
    if mode not in ("simple", "simple+oidc"):
        raise HTTPException(status_code=400, detail="Simple auth not enabled. Use SSO.")

    # Sliding-window brute-force protection per client IP + username.
    from backend.core.rate_limiter import check_rate_limit
    client_ip = request.client.host if request.client else "unknown"
    allowed, _ = check_rate_limit(f"auth:login:{client_ip}:{req.username}", max_requests=20, window_seconds=300)
    if not allowed:
        raise HTTPException(status_code=429, detail="登录尝试过于频繁，请稍后再试")

    is_super_admin = req.username == config.SUPER_ADMIN_USERNAME

    # Look up user in DB (super admin auto-created if missing)
    user = db.query(User).filter_by(username=req.username).first()
    if is_super_admin and not user:
        user = User(username=req.username, role="admin")
        db.add(user)
        db.commit()

    if not user or not getattr(user, "is_active", True):
        audit_logger.log(action="user.login_failed", resource_type="user", request=request, success=False, details={"username": req.username})
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Password check: DB password_hash takes priority, env var fallback for super admin
    import hmac as _hmac
    from backend.core.auth import hash_password, verify_password
    needs_rehash = False
    if user.password_hash:
        password_ok, needs_rehash = verify_password(req.password, user.password_hash)
    elif is_super_admin and config.SUPER_ADMIN_PASS:
        password_ok = _hmac.compare_digest(req.password, config.SUPER_ADMIN_PASS)
    else:
        password_ok = False

    if not password_ok:
        audit_logger.log(action="user.login_failed", user=user, resource_type="user", request=request, success=False)
        raise HTTPException(status_code=401, detail="Invalid credentials")

    if needs_rehash:
        try:
            user.password_hash = hash_password(req.password)
            db.commit()
        except Exception:
            db.rollback()

    role = user.role or ("admin" if is_super_admin else "user")
    token = create_token(user.username, role)
    audit_logger.log(action="user.login", user=user, resource_type="user", request=request)
    return LoginResponse(token=token, username=user.username, role=role)


# ---------------------------------------------------------------------------
# GET /api/auth/sso/authorize — PKCE flow start
# ---------------------------------------------------------------------------

def _get_redis():
    """Return shared pooled Redis client for SSO state storage."""
    from backend.core.redis_client import get_redis_client
    return get_redis_client()


def _validate_sso_redirect_uri(redirect_uri: str, request: Request) -> None:
    from urllib.parse import urlsplit
    parsed = urlsplit(redirect_uri)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise HTTPException(status_code=400, detail="Invalid redirect_uri")
    allowed_origins = {
        o.strip().rstrip("/")
        for o in (config.CORS_ORIGINS or "").split(",")
        if o.strip() and o.strip() != "*"
    }
    req_origin = f"{request.url.scheme}://{request.headers.get('host', request.url.netloc)}".rstrip("/")
    allowed_origins.add(req_origin)
    target_origin = f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
    if target_origin not in allowed_origins:
        raise HTTPException(status_code=400, detail="redirect_uri origin is not allowed")


@router.get("/sso/authorize")
def sso_authorize(
    request: Request,
    redirect_uri: str = Query(...),
    db: Session = Depends(get_db),
):
    """Generate PKCE challenge + state, store in Redis, return authorization_url."""
    mode = config.auth_mode
    if mode not in ("oidc", "simple+oidc"):
        raise HTTPException(status_code=400, detail="SSO auth not enabled")
    _validate_sso_redirect_uri(redirect_uri, request)

    provider = db.query(SSOProvider).filter_by(is_active=True).first()
    if not provider:
        raise HTTPException(status_code=400, detail="No SSO provider configured")

    from backend.core.oidc import OIDCClient
    client = OIDCClient(provider)

    # Auto-discover endpoints if missing
    if not provider.authorization_endpoint or not provider.token_endpoint:
        try:
            client.discover()
            db.commit()
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"OIDC discovery failed: {e}")

    # Generate PKCE parameters
    state = secrets.token_hex(32)
    nonce = secrets.token_hex(16)
    code_verifier = secrets.token_urlsafe(64)  # 64 bytes -> 86 chars
    code_challenge = urlsafe_b64encode(
        hashlib.sha256(code_verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")

    # Store in Redis (5 min TTL)
    r = _get_redis()
    r.setex(
        f"sso_state:{state}",
        300,
        json.dumps({
            "code_verifier": code_verifier,
            "nonce": nonce,
            "redirect_uri": redirect_uri,
        }),
    )

    authorization_url = client.get_authorization_url(
        redirect_uri=redirect_uri,
        state=state,
        nonce=nonce,
        code_challenge=code_challenge,
    )

    return {"authorization_url": authorization_url}


# ---------------------------------------------------------------------------
# POST /api/auth/sso/callback — code exchange + token validation
# ---------------------------------------------------------------------------

class SSOCallbackRequest(BaseModel):
    code: str
    state: str


@router.post("/sso/callback", response_model=LoginResponse)
def sso_callback(req: SSOCallbackRequest, request: Request, db: Session = Depends(get_db)):
    """Exchange authorization code for tokens, validate, upsert user, return JWT."""
    mode = config.auth_mode
    if mode not in ("oidc", "simple+oidc"):
        raise HTTPException(status_code=400, detail="SSO auth not enabled")

    # 1. Validate state from Redis
    r = _get_redis()
    state_key = f"sso_state:{req.state}"
    state_data = r.get(state_key)
    if not state_data:
        raise HTTPException(status_code=400, detail="Invalid or expired state")
    r.delete(state_key)  # one-time use

    state_json = json.loads(state_data)
    code_verifier = state_json["code_verifier"]
    nonce = state_json["nonce"]
    redirect_uri = state_json["redirect_uri"]

    # 2. Get provider
    provider = db.query(SSOProvider).filter_by(is_active=True).first()
    if not provider:
        raise HTTPException(status_code=400, detail="No SSO provider configured")

    from backend.core.oidc import OIDCClient
    client = OIDCClient(provider)

    # 3. Exchange code for tokens
    try:
        token_response = client.exchange_code(
            code=req.code,
            redirect_uri=redirect_uri,
            code_verifier=code_verifier,
        )
    except Exception as e:
        logger.error(f"SSO code exchange failed: {e}")
        raise HTTPException(status_code=401, detail=f"Token exchange failed: {e}")

    id_token = token_response.get("id_token")
    if not id_token:
        raise HTTPException(status_code=401, detail="No id_token in response")

    # 4. Validate id_token signature (JWKS)
    try:
        payload = client.validate_id_token(id_token, nonce=nonce)
    except Exception as e:
        logger.error(f"SSO token validation failed: {e}")
        raise HTTPException(status_code=401, detail=f"Token validation failed: {e}")

    # 5. Extract user info
    user_info = client.extract_user_info(payload)
    sub = user_info["sub"]
    username = user_info["username"]
    email = user_info["email"]
    groups = user_info["groups"]

    if not username:
        raise HTTPException(status_code=401, detail="No username in SSO token")

    # 6. Find or create user (by sso_subject first, then username)
    user = db.query(User).filter_by(sso_subject=sub, sso_provider_id=provider.id).first()
    if not user:
        user = db.query(User).filter_by(username=username).first()

    default_role = get_setting("sso_default_role", "user")

    if not user:
        # Auto-register check
        auto_register = get_setting("sso_auto_register", "true")
        if auto_register.lower() != "true":
            raise HTTPException(
                status_code=403,
                detail="Account not provisioned. Contact your administrator.",
            )
        try:
            check_platform_user_limit(
                db,
                requested_new=1,
                context={"entry_point": "sso_auto_registration"},
            )
        except LicenseBlocked as exc:
            raise as_http_exception(exc)
        user = User(
            username=username,
            role=default_role,
            sso_provider_id=provider.id,
            sso_subject=sub,
        )
        db.add(user)
        logger.info(f"SSO auto-registered user: {username}")

    # 7. Reject deactivated accounts before refreshing roles or issuing tokens
    if not getattr(user, "is_active", True):
        raise HTTPException(status_code=403, detail="Account is deactivated")

    # Role mapping (refreshed every login)
    role = client.map_role(groups, default_role=default_role)
    user.role = role
    user.sso_provider_id = provider.id
    user.sso_subject = sub
    user.sso_email = email
    user.sso_groups = json.dumps(groups)
    user.last_sso_login = datetime.utcnow()

    # 8. Project role auto-assignment (additive only)
    try:
        all_projects = db.query(Project).filter_by(is_active=True).all()
        project_assignments = client.map_project_roles(groups, all_projects)
        role_priority = {"owner": 4, "editor": 3, "viewer": 2}
        for assignment in project_assignments:
            existing = (
                db.query(ProjectMember)
                .filter_by(user_id=user.id, project_id=assignment["project_id"])
                .first()
            )
            if not existing:
                db.add(ProjectMember(
                    user_id=user.id,
                    project_id=assignment["project_id"],
                    role=assignment["role"],
                ))
            elif role_priority.get(assignment["role"], 0) > role_priority.get(existing.role, 0):
                existing.role = assignment["role"]
    except Exception as e:
        logger.warning(f"Project role mapping failed (non-fatal): {e}")

    db.commit()

    token = create_token(user.username, user.role)
    audit_logger.log(
        action="user.login", user=user, resource_type="user",
        request=request, details={"method": "sso", "provider": provider.name},
    )
    return LoginResponse(token=token, username=user.username, role=user.role)


# ---------------------------------------------------------------------------
# POST /api/auth/keycloak — DEPRECATED (kept for backward compat)
# ---------------------------------------------------------------------------

class KeycloakTokenRequest(BaseModel):
    access_token: str


@router.post("/keycloak", response_model=LoginResponse, deprecated=True)
def keycloak_login(req: KeycloakTokenRequest, db: Session = Depends(get_db)):
    """[DEPRECATED] Exchange Keycloak access_token for local JWT.

    Use /api/auth/sso/authorize + /api/auth/sso/callback instead.
    """
    import jwt as pyjwt
    try:
        payload = pyjwt.decode(req.access_token, options={"verify_signature": False})
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Invalid Keycloak token: {e}")

    username = payload.get("preferred_username") or payload.get("sub", "")
    if not username:
        raise HTTPException(status_code=401, detail="No username in Keycloak token")

    realm_roles = payload.get("realm_access", {}).get("roles", [])
    role = "admin" if "admin" in realm_roles else "user"

    user = db.query(User).filter_by(username=username).first()
    if not user:
        user = User(username=username, role=role)
        db.add(user)
    else:
        user.role = role
    db.commit()

    token = create_token(username, role)
    audit_logger.log(action="user.login", user=user, resource_type="user", details={"method": "keycloak"})
    return LoginResponse(token=token, username=username, role=role)
