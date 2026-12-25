"""Retired configuration names: hide/reject edits without deleting saved user data."""
PREFIXES = ('cai_', 'vuln_test_', 'celery_vuln_test_', 'sast_verify_',
            'agent_sandbox_ai_mcp_pentest_', 'hexstrike_')
KEYS = frozenset({'local_ai_provider', 'local_ai_endpoint', 'local_ai_model',
                  'local_ai_api_key', 'local_ai_companion_enabled',
                  'local_ai_companion_endpoint'})

def is_retired_setting(key: str) -> bool:
    return key in KEYS or key.startswith(PREFIXES)
