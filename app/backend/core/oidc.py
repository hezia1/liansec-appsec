"""OIDC client for generic SSO integration.

Supports Authorization Code + PKCE flow with JWKS token verification.
Compatible with Keycloak, Okta, Azure AD, Auth0, and any standard OIDC provider.
"""

import hashlib
import json
import logging
import time
from fnmatch import fnmatch

import httpx
import jwt as pyjwt
from jwt import PyJWKClient, PyJWK

from backend.db.models import SSOProvider

logger = logging.getLogger(__name__)

# JWKS cache: provider_id -> (jwks_data, fetched_at)
_jwks_cache: dict[int, tuple[dict, float]] = {}
_JWKS_CACHE_TTL = 3600  # 1 hour


_ALLOWED_OIDC_ALGS = frozenset({"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512"})


class OIDCClient:
    """OIDC protocol client bound to a specific SSOProvider."""

    def __init__(self, provider: SSOProvider):
        self.provider = provider
        self._http = httpx.Client(timeout=10.0, verify=True)

    def close(self) -> None:
        self._http.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def discover(self) -> dict:
        """Fetch .well-known/openid-configuration and fill provider endpoints."""
        url = self.provider.issuer_url.rstrip("/") + "/.well-known/openid-configuration"
        resp = self._http.get(url)
        resp.raise_for_status()
        data = resp.json()

        self.provider.authorization_endpoint = data.get("authorization_endpoint", "")
        self.provider.token_endpoint = data.get("token_endpoint", "")
        self.provider.jwks_uri = data.get("jwks_uri", "")
        self.provider.userinfo_endpoint = data.get("userinfo_endpoint", "")
        return data

    def get_authorization_url(
        self,
        redirect_uri: str,
        state: str,
        nonce: str,
        code_challenge: str,
    ) -> str:
        """Build authorization URL with PKCE challenge."""
        endpoint = self.provider.authorization_endpoint
        if not endpoint:
            raise ValueError("authorization_endpoint not configured; run discover() first")

        scopes = self.provider.scopes or "openid profile email"
        params = {
            "response_type": "code",
            "client_id": self.provider.client_id,
            "redirect_uri": redirect_uri,
            "scope": scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        qs = str(httpx.QueryParams(params))
        return f"{endpoint}?{qs}"

    def exchange_code(self, code: str, redirect_uri: str, code_verifier: str) -> dict:
        """Exchange authorization code for tokens (id_token + access_token)."""
        endpoint = self.provider.token_endpoint
        if not endpoint:
            raise ValueError("token_endpoint not configured; run discover() first")

        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": self.provider.client_id,
            "code_verifier": code_verifier,
        }
        if self.provider.client_secret:
            data["client_secret"] = self.provider.client_secret

        resp = self._http.post(endpoint, data=data)
        resp.raise_for_status()
        return resp.json()

    def validate_id_token(self, id_token: str, nonce: str) -> dict:
        """Validate id_token signature (JWKS), iss, aud, exp, nonce."""
        jwks = self.get_jwks()

        # Decode header to find kid
        header = pyjwt.get_unverified_header(id_token)
        kid = header.get("kid")
        alg = header.get("alg", "RS256")
        if alg not in _ALLOWED_OIDC_ALGS:
            raise ValueError(f"Unsupported OIDC signing algorithm: {alg}")

        # Find matching key
        signing_key = None
        for key_data in jwks.get("keys", []):
            if key_data.get("kid") == kid:
                signing_key = PyJWK(key_data, algorithm=alg)
                break

        if not signing_key:
            # kid not found — force refresh cache once
            jwks = self._fetch_jwks(force=True)
            for key_data in jwks.get("keys", []):
                if key_data.get("kid") == kid:
                    signing_key = PyJWK(key_data, algorithm=alg)
                    break

        if not signing_key:
            raise ValueError(f"No matching key found for kid={kid}")

        payload = pyjwt.decode(
            id_token,
            signing_key.key,
            algorithms=[alg],
            audience=self.provider.client_id,
            issuer=self.provider.issuer_url,
            options={"require": ["exp", "iss", "aud"]},
        )

        # Verify nonce
        if payload.get("nonce") != nonce:
            raise ValueError("Nonce mismatch")

        return payload

    def get_jwks(self) -> dict:
        """Return JWKS, cached for 1 hour. Offline: use jwks_static."""
        provider_id = self.provider.id or 0

        # Check cache
        if provider_id in _jwks_cache:
            data, fetched_at = _jwks_cache[provider_id]
            if time.time() - fetched_at < _JWKS_CACHE_TTL:
                return data

        return self._fetch_jwks()

    def _fetch_jwks(self, force: bool = False) -> dict:
        """Fetch JWKS from jwks_uri or fall back to jwks_static."""
        provider_id = self.provider.id or 0

        # Try static JWKS first (offline environments)
        if self.provider.jwks_static:
            try:
                data = json.loads(self.provider.jwks_static)
                _jwks_cache[provider_id] = (data, time.time())
                return data
            except json.JSONDecodeError:
                logger.warning("jwks_static is not valid JSON, trying jwks_uri")

        if not self.provider.jwks_uri:
            raise ValueError("No jwks_uri configured and no valid jwks_static")

        resp = self._http.get(self.provider.jwks_uri)
        resp.raise_for_status()
        data = resp.json()
        _jwks_cache[provider_id] = (data, time.time())
        return data

    def extract_user_info(self, token_payload: dict) -> dict:
        """Extract username/email/groups from token using configured claim names.

        Supports dot-notation for nested claims: 'realm_access.roles' ->
        payload['realm_access']['roles'].
        """
        def _get_nested(obj: dict, path: str):
            parts = path.split(".")
            current = obj
            for part in parts:
                if isinstance(current, dict):
                    current = current.get(part)
                else:
                    return None
            return current

        username_claim = self.provider.username_claim or "preferred_username"
        email_claim = self.provider.email_claim or "email"
        groups_claim = self.provider.groups_claim or "groups"

        username = _get_nested(token_payload, username_claim) or token_payload.get("sub", "")
        email = _get_nested(token_payload, email_claim) or ""
        groups = _get_nested(token_payload, groups_claim) or []

        if isinstance(groups, str):
            groups = [groups]

        return {
            "sub": token_payload.get("sub", ""),
            "username": username,
            "email": email,
            "groups": groups,
        }

    def map_role(self, idp_groups: list[str], default_role: str = "user") -> str:
        """Map IdP groups to local role (admin/user/viewer).

        Checks role_mapping JSON in priority order: admin > user > viewer.
        '*' matches all groups.
        """
        if not self.provider.role_mapping:
            return default_role

        try:
            mapping = json.loads(self.provider.role_mapping)
        except (json.JSONDecodeError, TypeError):
            return default_role

        group_set = set(idp_groups)

        # Check in priority order
        for role in ["admin", "user", "viewer"]:
            patterns = mapping.get(role, [])
            if not patterns:
                continue
            for pattern in patterns:
                if pattern == "*":
                    return role
                if pattern in group_set:
                    return role

        return default_role

    def map_project_roles(self, idp_groups: list[str], all_projects: list) -> list[dict]:
        """Map IdP groups to ProjectMember assignments using fnmatch wildcards.

        Returns list of {"project_id": int, "project_name": str, "role": str}.
        """
        if not self.provider.project_role_mapping:
            return []

        try:
            mapping = json.loads(self.provider.project_role_mapping)
        except (json.JSONDecodeError, TypeError):
            return []

        assignments: dict[int, dict] = {}  # project_id -> best assignment
        role_priority = {"owner": 4, "editor": 3, "viewer": 2}

        for group_name, rule in mapping.items():
            if group_name not in idp_groups:
                continue
            project_pattern = rule.get("project_name", "")
            target_role = rule.get("role", "viewer")

            for project in all_projects:
                p_name = project.name if hasattr(project, "name") else project.get("name", "")
                p_id = project.id if hasattr(project, "id") else project.get("id", 0)

                if fnmatch(p_name, project_pattern):
                    existing = assignments.get(p_id)
                    if not existing or role_priority.get(target_role, 0) > role_priority.get(existing["role"], 0):
                        assignments[p_id] = {
                            "project_id": p_id,
                            "project_name": p_name,
                            "role": target_role,
                        }

        return list(assignments.values())
