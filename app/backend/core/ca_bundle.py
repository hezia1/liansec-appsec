"""Custom CA certificate management.

Builds a combined CA bundle (system CAs + user-provided CA) so that Python
libraries (httpx, openai, requests) trust internal HTTPS endpoints without
any deployment-time configuration.

Two sources for custom CAs (both are merged):
  1. Settings → custom_ca_cert (PEM text, configured from admin UI)
  2. /app/certs/*.crt files (volume-mounted, fallback for air-gapped envs)

Usage:
    from backend.core.ca_bundle import ensure_ca_bundle
    ensure_ca_bundle()  # Call once at startup and after Settings change
"""

import glob
import logging
import os

logger = logging.getLogger(__name__)

# Where we write the combined bundle (writable by scanner user)
BUNDLE_PATH = "/app/data/ca-bundle.crt"
# System CA bundle (Debian/Ubuntu)
SYSTEM_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
# Volume-mounted certs directory (optional)
CERTS_DIR = "/app/certs"


def ensure_ca_bundle():
    """Read custom CAs from Settings + /app/certs/, build combined bundle, set env vars.

    Safe to call multiple times (idempotent). If no custom cert is configured,
    env vars point to the system bundle.
    """
    # Source 1: Settings DB
    try:
        from backend.core.config import get_setting
        settings_pem = (get_setting("custom_ca_cert") or "").strip()
    except Exception:
        settings_pem = ""

    # Source 2: Volume-mounted .crt files
    file_pems = []
    for crt_path in sorted(glob.glob(os.path.join(CERTS_DIR, "*.crt"))):
        try:
            with open(crt_path, "r") as f:
                pem = f.read().strip()
                if pem:
                    file_pems.append(pem)
        except Exception:
            pass

    if not settings_pem and not file_pems:
        # No custom certs — use system bundle directly
        _set_ssl_env(SYSTEM_BUNDLE)
        return

    # Build combined bundle: system CAs + custom CAs
    try:
        system_certs = ""
        if os.path.isfile(SYSTEM_BUNDLE):
            with open(SYSTEM_BUNDLE, "r") as f:
                system_certs = f.read()

        parts = [system_certs.rstrip("\n")]
        if settings_pem:
            parts.append("\n# Custom CA from Settings\n" + settings_pem)
        for pem in file_pems:
            parts.append("\n# Custom CA from /app/certs/\n" + pem)

        combined = "\n".join(parts) + "\n"

        os.makedirs(os.path.dirname(BUNDLE_PATH), exist_ok=True)
        with open(BUNDLE_PATH, "w") as f:
            f.write(combined)

        _set_ssl_env(BUNDLE_PATH)
        logger.info("Custom CA bundle written to %s (%d custom cert(s))",
                     BUNDLE_PATH, (1 if settings_pem else 0) + len(file_pems))
    except Exception as e:
        logger.warning("Failed to build custom CA bundle: %s", e)
        _set_ssl_env(SYSTEM_BUNDLE)


def _set_ssl_env(bundle_path: str):
    """Set environment variables so all Python HTTP libraries use our bundle."""
    os.environ["SSL_CERT_FILE"] = bundle_path
    os.environ["REQUESTS_CA_BUNDLE"] = bundle_path
    # Node.js (Claude CLI) — only relevant for worker, harmless for backend
    # Entrypoints may export an empty value; setdefault would leave it empty.
    if not os.environ.get("NODE_EXTRA_CA_CERTS"):
        os.environ["NODE_EXTRA_CA_CERTS"] = bundle_path
