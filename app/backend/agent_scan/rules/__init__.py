"""Rule engine for Agent Supply Chain Scanner."""

from backend.agent_scan.rules.base import RuleRegistry
from backend.agent_scan.rules.execution import EXECUTION_RULES
from backend.agent_scan.rules.secrets import SECRETS_RULES
from backend.agent_scan.rules.network import NETWORK_RULES
from backend.agent_scan.rules.prompt_injection import PROMPT_INJECTION_RULES
from backend.agent_scan.rules.obfuscation import OBFUSCATION_RULES
from backend.agent_scan.rules.persistence import PERSISTENCE_RULES
from backend.agent_scan.rules.supply_chain import SUPPLY_CHAIN_RULES
from backend.agent_scan.rules.social_engineering import SOCIAL_ENGINEERING_RULES
from backend.agent_scan.rules.reconnaissance import RECONNAISSANCE_RULES

_global_registry: RuleRegistry | None = None


def get_global_registry() -> RuleRegistry:
    """Get or create the singleton global rule registry."""
    global _global_registry
    if _global_registry is None:
        _global_registry = RuleRegistry()
        _global_registry.register(EXECUTION_RULES)
        _global_registry.register(SECRETS_RULES)
        _global_registry.register(NETWORK_RULES)
        _global_registry.register(PROMPT_INJECTION_RULES)
        _global_registry.register(OBFUSCATION_RULES)
        _global_registry.register(PERSISTENCE_RULES)
        _global_registry.register(SUPPLY_CHAIN_RULES)
        _global_registry.register(SOCIAL_ENGINEERING_RULES)
        _global_registry.register(RECONNAISSANCE_RULES)
    return _global_registry
