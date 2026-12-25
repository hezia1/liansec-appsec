"""Legacy capability API compatibility. Local edition never validates license keys."""
from backend.core.local_edition import capabilities, FEATURES

def check_license_cached():
    return True

def get_licensed_features_cached():
    return list(FEATURES)

def check_module_licensed(path):
    return not path.startswith("/api/vuln-master"), None

def get_license_info(db):
    return capabilities(db)

def verify_license(key):
    return None

def activate_license(*args, **kwargs):
    raise ValueError("No activation is required for the local edition")
