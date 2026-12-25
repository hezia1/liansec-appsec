"""Platform audit model boundary; native penetration configures itself."""
import os
from backend.core.config import get_setting

class AIUnavailableError(RuntimeError):
    pass

def ai_state():
    enabled = os.getenv('AI_EXTERNAL_ENABLED', 'true').lower() == 'true'
    mode = get_setting('local_ai_mode', 'external' if enabled else 'disabled')
    auth = get_setting('claude_auth_type', 'api_key')
    endpoint = get_setting('claude_base_url', '') or ''
    model = get_setting('claude_model', '') or ''
    configured = bool(model and (
        (auth == 'api_key' and endpoint and get_setting('claude_api_key', ''))
        or (auth == 'oauth' and (get_setting('claude_oauth_token', '') or os.getenv('CLAUDE_CODE_OAUTH_TOKEN', '')))))
    ready = enabled and mode == 'external' and configured
    return {'mode': mode, 'provider': 'anthropic', 'endpoint': endpoint, 'model': model,
            'channels': {'agent_and_source_audit': {'protocol': 'anthropic', 'endpoint': endpoint,
                                                   'model': model, 'configured': configured}},
            'external_enabled': enabled, 'configured': configured, 'ready': ready,
            'cli_ready': ready, 'cli_configured': configured,
            'status': 'ready' if ready else 'not_configured'}

def ensure_external_ai(kind='cli'):
    state = ai_state()
    if kind != 'cli' or not state['cli_ready']:
        raise AIUnavailableError('AI_NOT_CONFIGURED: ' + kind + ' model endpoint is disabled or not configured')
    return state
