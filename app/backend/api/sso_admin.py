"""SSO Provider management API (admin-only)."""

import logging
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.core.auth import require_role
from backend.core.database import get_db
from backend.core.oidc import OIDCClient
from backend.db.models import SSOProvider, User

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/sso", tags=["sso"])


class SSOProviderSchema(BaseModel):
    name: str
    issuer_url: str
    client_id: str
    client_secret: str | None = None
    scopes: str = "openid profile email"
    authorization_endpoint: str | None = None
    token_endpoint: str | None = None
    jwks_uri: str | None = None
    userinfo_endpoint: str | None = None
    jwks_static: str | None = None
    username_claim: str = "preferred_username"
    email_claim: str = "email"
    groups_claim: str = "groups"
    role_mapping: str | None = None
    project_role_mapping: str | None = None


class SSOProviderResponse(BaseModel):
    id: int
    name: str
    provider_type: str
    is_active: bool
    issuer_url: str
    client_id: str
    client_secret_set: bool  # masked — never expose actual secret
    scopes: str | None
    authorization_endpoint: str | None
    token_endpoint: str | None
    jwks_uri: str | None
    userinfo_endpoint: str | None
    jwks_static: str | None
    username_claim: str | None
    email_claim: str | None
    groups_claim: str | None
    role_mapping: str | None
    project_role_mapping: str | None


def _to_response(p: SSOProvider) -> dict:
    return {
        "id": p.id,
        "name": p.name,
        "provider_type": p.provider_type or "oidc",
        "is_active": p.is_active,
        "issuer_url": p.issuer_url,
        "client_id": p.client_id,
        "client_secret_set": bool(p.client_secret),
        "scopes": p.scopes,
        "authorization_endpoint": p.authorization_endpoint,
        "token_endpoint": p.token_endpoint,
        "jwks_uri": p.jwks_uri,
        "userinfo_endpoint": p.userinfo_endpoint,
        "jwks_static": p.jwks_static,
        "username_claim": p.username_claim,
        "email_claim": p.email_claim,
        "groups_claim": p.groups_claim,
        "role_mapping": p.role_mapping,
        "project_role_mapping": p.project_role_mapping,
    }


@router.get("/provider", response_model=SSOProviderResponse)
def get_provider(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_role("admin")),
):
    """Get current SSO provider config (client_secret masked)."""
    provider = db.query(SSOProvider).filter_by(is_active=True).first()
    if not provider:
        raise HTTPException(status_code=404, detail="No SSO provider configured")
    return _to_response(provider)


@router.put("/provider", response_model=SSOProviderResponse)
def upsert_provider(
    data: SSOProviderSchema,
    db: Session = Depends(get_db),
    _admin: User = Depends(require_role("admin")),
):
    """Create or update SSO provider (only one active at a time)."""
    provider = db.query(SSOProvider).filter_by(is_active=True).first()
    if not provider:
        provider = SSOProvider()
        db.add(provider)

    provider.name = data.name
    provider.issuer_url = data.issuer_url.rstrip("/")
    provider.client_id = data.client_id
    if data.client_secret is not None:
        provider.client_secret = data.client_secret
    provider.scopes = data.scopes
    provider.authorization_endpoint = data.authorization_endpoint
    provider.token_endpoint = data.token_endpoint
    provider.jwks_uri = data.jwks_uri
    provider.userinfo_endpoint = data.userinfo_endpoint
    provider.jwks_static = data.jwks_static
    provider.username_claim = data.username_claim
    provider.email_claim = data.email_claim
    provider.groups_claim = data.groups_claim
    provider.role_mapping = data.role_mapping
    provider.project_role_mapping = data.project_role_mapping
    provider.is_active = True

    db.commit()
    db.refresh(provider)
    logger.info(f"SSO provider updated: {provider.name} (issuer={provider.issuer_url})")
    return _to_response(provider)


@router.delete("/provider")
def delete_provider(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_role("admin")),
):
    """Disable SSO provider."""
    provider = db.query(SSOProvider).filter_by(is_active=True).first()
    if not provider:
        raise HTTPException(status_code=404, detail="No SSO provider configured")

    provider.is_active = False
    db.commit()
    logger.info(f"SSO provider disabled: {provider.name}")
    return {"detail": "SSO provider disabled"}


class DiscoverRequest(BaseModel):
    issuer_url: str


@router.post("/provider/discover")
def discover_endpoints(
    data: DiscoverRequest,
    _admin: User = Depends(require_role("admin")),
):
    """Fetch .well-known/openid-configuration from issuer_url."""
    # Create a temporary provider for discovery
    temp = SSOProvider(
        name="temp",
        issuer_url=data.issuer_url.rstrip("/"),
        client_id="temp",
    )
    client = OIDCClient(temp)
    try:
        config = client.discover()
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Discovery failed: {e}")

    return {
        "authorization_endpoint": config.get("authorization_endpoint"),
        "token_endpoint": config.get("token_endpoint"),
        "jwks_uri": config.get("jwks_uri"),
        "userinfo_endpoint": config.get("userinfo_endpoint"),
        "issuer": config.get("issuer"),
        "scopes_supported": config.get("scopes_supported"),
    }


@router.post("/provider/test")
def test_connection(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_role("admin")),
):
    """Test SSO connection: check .well-known reachable and JWKS fetchable."""
    provider = db.query(SSOProvider).filter_by(is_active=True).first()
    if not provider:
        raise HTTPException(status_code=404, detail="No SSO provider configured")

    client = OIDCClient(provider)
    result = {"discovery": False, "jwks": False, "errors": []}

    # Test discovery
    try:
        client.discover()
        result["discovery"] = True
    except Exception as e:
        result["errors"].append(f"Discovery: {e}")

    # Test JWKS
    try:
        jwks = client.get_jwks()
        result["jwks"] = bool(jwks.get("keys"))
    except Exception as e:
        result["errors"].append(f"JWKS: {e}")

    return result
