"""Authentication middleware and utilities."""

import hashlib
import hmac
import os

try:
    import bcrypt as _bcrypt
except Exception:  # pragma: no cover - optional fallback in minimal test envs
    _bcrypt = None


def hash_password(password: str) -> str:
    """Hash a password with bcrypt when available, falling back to salted PBKDF2."""
    if _bcrypt is not None:
        return _bcrypt.hashpw(password.encode("utf-8"), _bcrypt.gensalt()).decode("ascii")
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 260000)
    return f"pbkdf2_sha256$260000${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> tuple[bool, bool]:
    """Verify password against stored hash.

    Returns (is_valid, needs_rehash). Supports bcrypt, pbkdf2_sha256, and
    legacy unsalted SHA-256 hex hashes for seamless transparent migration.
    """
    if not stored_hash:
        return False, False
    if stored_hash.startswith(("$2a$", "$2b$", "$2y$")):
        if _bcrypt is None:
            return False, False
        try:
            ok = _bcrypt.checkpw(password.encode("utf-8"), stored_hash.encode("ascii"))
            return ok, False
        except Exception:
            return False, False
    if stored_hash.startswith("pbkdf2_sha256$"):
        parts = stored_hash.split("$")
        if len(parts) != 4:
            return False, False
        try:
            iterations = int(parts[1])
            salt = bytes.fromhex(parts[2])
            expected = bytes.fromhex(parts[3])
            actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
            ok = hmac.compare_digest(actual, expected)
            return ok, ok and (_bcrypt is not None)
        except Exception:
            return False, False
    legacy = hashlib.sha256(password.encode("utf-8")).hexdigest()
    ok = hmac.compare_digest(stored_hash, legacy)
    return ok, ok

import jwt
from datetime import datetime, timedelta
from fastapi import Depends, Header, HTTPException, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from backend.core.config import config
from backend.core.database import get_db
from backend.db.models import User, ProjectMember, ProjectApiKey

security = HTTPBearer(auto_error=False)

API_KEY_HEADER = "X-API-Key"


def owner_api_key_route_allowed(request: Request) -> bool:
    """Limit owner-backed keys to GRC and security-scan API surfaces."""
    path = request.url.path.rstrip("/") or "/"
    method = request.method.upper()

    # Preserve the existing full Agent Scan automation contract.
    if path == "/api/agent-scan" or path.startswith("/api/agent-scan/"):
        return True

    # Scan creation plus result polling. Lifecycle mutations remain JWT-only.
    if path == "/api/scans":
        return method in {"GET", "POST"}
    if path == "/api/scans/quick":
        return method == "POST"
    if path.startswith("/api/scans/"):
        return method == "GET"

    if path == "/api/scan":
        return method == "POST"
    if path.startswith("/api/scan/"):
        return method == "GET"

    if path == "/api/vuln-tests":
        return method in {"GET", "POST"}
    if path.startswith("/api/vuln-tests/"):
        return method == "GET"

    if path == "/api/vulnerabilities/retest":
        return method == "POST"
    if path == "/api/vulnerabilities" or path.startswith(
        "/api/vulnerabilities/"
    ):
        return method == "GET"

    if path == "/api/sbom" or path.startswith("/api/sbom/"):
        return method == "GET"

    parts = path.strip("/").split("/")
    if parts[:2] != ["api", "projects"]:
        return False
    if len(parts) == 2:
        return method == "GET"
    if len(parts) < 3 or not parts[2].isdigit():
        return False
    if len(parts) == 3:
        return method == "GET"

    suffix = "/".join(parts[3:])
    if suffix == "grc-integration":
        return method in {"GET", "PUT", "DELETE"}
    if method == "POST" and suffix == "sca/scan":
        return True
    if method != "GET":
        return False
    return (
        suffix == "licenses"
        or suffix.startswith("licenses/")
        or suffix in {
            "sbom",
            "sbom/branches",
            "sbom/download",
            "sca/stats",
            "sca/export",
            "sca/vulnerabilities/export",
        }
        or suffix == "sbom/components"
        or suffix.startswith("sbom/components/")
        or suffix == "sbom/graph"
        or suffix == "sca/vulnerabilities"
    )


def create_token(username: str, role: str) -> str:
    payload = {
        "sub": username,
        "role": role,
        "exp": datetime.utcnow() + timedelta(hours=config.JWT_EXPIRE_HOURS),
    }
    return jwt.encode(payload, config.JWT_SECRET, algorithm="HS256")


def decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, config.JWT_SECRET, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")


def get_current_user(
    request: Request,
    x_api_key: str | None = Header(None, alias=API_KEY_HEADER),
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
) -> User:
    """Extract the current user from a global/personal API key or JWT."""
    if x_api_key:
        if not owner_api_key_route_allowed(request):
            raise HTTPException(status_code=401, detail="Invalid API key")
        verified = verify_api_key(x_api_key, db=db)
        if (
            not isinstance(verified, dict) or
            verified.get("project_id") is not None or
            verified.get("key_type") not in {"global", "personal"}
        ):
            raise HTTPException(status_code=401, detail="Invalid API key")
        created_by = verified.get("created_by")
        if not created_by:
            raise HTTPException(status_code=403, detail="API key owner not found")

        user = db.query(User).filter_by(username=created_by).first()
        if not user or not getattr(user, "is_active", True):
            raise HTTPException(status_code=403, detail="API key owner not found")
        if user.username == config.SUPER_ADMIN_USERNAME:
            user.role = "admin"
        return user

    if not credentials:
        raise HTTPException(status_code=401, detail="Not authenticated")

    payload = decode_token(credentials.credentials)
    username = payload.get("sub")
    if not username:
        raise HTTPException(status_code=401, detail="Invalid token payload")

    user = db.query(User).filter_by(username=username).first()
    if not user:
        raise HTTPException(status_code=403, detail="User not found")
    if not getattr(user, "is_active", True):
        raise HTTPException(status_code=403, detail="Inactive user")
    if username == config.SUPER_ADMIN_USERNAME:
        user.role = "admin"
    return user


def require_role(*roles: str):
    """FastAPI dependency factory: require specific roles."""
    def checker(user: User = Depends(get_current_user)):
        if user.role not in roles:
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return user
    return checker


def require_super_admin(user: User = Depends(get_current_user)) -> User:
    """Require the user to be the super admin (username matches SUPER_ADMIN_USERNAME).

    Unlike regular admin check, this verifies both role AND username to ensure
    only the designated super admin can access sensitive operations like log export.
    """
    if user.username != config.SUPER_ADMIN_USERNAME:
        raise HTTPException(status_code=403, detail="Super admin only")
    return user


def get_user_project_ids(db: Session, user: User) -> list[int]:
    """Return project IDs accessible to a user. Admin gets all."""
    if user.role == "admin":
        from backend.db.models import Project
        return [p.id for p in db.query(Project.id).filter_by(is_active=True).all()]

    memberships = db.query(ProjectMember.project_id).filter_by(user_id=user.id).all()
    return [m.project_id for m in memberships]


def require_project_access(project_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """FastAPI dependency: require the user has access to the given project."""
    if user.role == "admin":
        return user

    membership = (
        db.query(ProjectMember)
        .filter_by(user_id=user.id, project_id=project_id)
        .first()
    )
    if not membership:
        raise HTTPException(status_code=403, detail="No access to this project")
    return user


def get_project_role(db: Session, user: User, project_id: int) -> str | None:
    """Return user's role in a project. Admin returns 'admin'. None if no access."""
    if user.role == "admin":
        return "admin"
    membership = (
        db.query(ProjectMember)
        .filter_by(user_id=user.id, project_id=project_id)
        .first()
    )
    return membership.role if membership else None


def require_active_role(user: User = Depends(get_current_user)):
    """Require 'user' or 'admin' global role (not viewer). Use as FastAPI dependency."""
    if user.role == "viewer":
        raise HTTPException(status_code=403, detail="Viewer role cannot perform this action")
    return user


def require_project_role(db: Session, user: User, project_id: int, min_role: str = "editor"):
    """Check user has at least min_role on project. Raises 403 if not.

    Role hierarchy: admin > owner > editor > user > viewer
    """
    hierarchy = {"admin": 5, "owner": 4, "editor": 3, "user": 2, "viewer": 1}
    role = get_project_role(db, user, project_id)
    if role is None:
        raise HTTPException(status_code=403, detail="No access to this project")
    if hierarchy.get(role, 0) < hierarchy.get(min_role, 0):
        raise HTTPException(status_code=403, detail=f"Requires at least '{min_role}' role")
    return role


def effective_api_key_type(api_key: ProjectApiKey) -> str:
    """Return the explicit type or normalize one unmigrated legacy row."""
    key_type = getattr(api_key, "key_type", None)
    if key_type in {"global", "project", "personal"}:
        return key_type
    if key_type not in {None, ""}:
        return "invalid"
    return "global" if api_key.project_id is None else "project"


def verify_api_key(api_key: str, db: Session = None) -> dict | bool:
    """Verify API key for CI/CD integration.

    Returns:
        dict with project_id (may be None for global keys) if DB key matched,
        True if legacy Jenkins/JWT key matched,
        False if no match.
    """
    if not api_key:
        return False

    # Check DB API keys (hash-based lookup) — both project and global
    if db:
        from datetime import datetime as dt
        key_hash = hashlib.sha256(api_key.encode()).hexdigest()
        db_key = (
            db.query(ProjectApiKey)
            .filter_by(key_hash=key_hash, is_active=True)
            .first()
        )
        if db_key:
            # Check expiration
            if db_key.expires_at and db_key.expires_at < dt.utcnow():
                return False
            key_type = effective_api_key_type(db_key)
            if key_type == "invalid":
                return False
            if (key_type == "project") != (db_key.project_id is not None):
                return False
            return {
                "project_id": db_key.project_id,
                "key_name": db_key.name,
                "created_by": db_key.created_by,
                "key_type": key_type,
            }

    # Legacy: check against configured Jenkins API key (constant-time).
    # Never fall back to JWT_SECRET as an API key.
    jenkins_key = os.getenv("JENKINS_API_KEY", "")
    if jenkins_key and hmac.compare_digest(api_key, jenkins_key):
        return True
    return False
