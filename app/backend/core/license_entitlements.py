"""Compatibility imports for recovered callers; local usage has no commercial quota."""
from datetime import datetime
from backend.core.license_errors import LicenseBlocked
from backend.core.local_edition import (
    FEATURES as QUOTA_MODULES,
    capabilities as get_license_status,
    preflight as preflight_quota,
    record_usage as consume_quota,
    require_feature as require_entitlement,
    no_commercial_limit as check_platform_project_limit,
    no_commercial_limit as check_platform_user_limit,
)

def parse_dt(value):
    return value.replace(tzinfo=None) if isinstance(value, datetime) else datetime.fromisoformat(value.replace("Z", "+00:00")).replace(tzinfo=None)

def active_license(db):
    return None

def activate_license_payload(*args, **kwargs):
    raise ValueError("Local edition does not accept commercial licenses")

def adjust_quota_usage(*args, **kwargs):
    raise ValueError("Local edition has no commercial quota adjustments")
