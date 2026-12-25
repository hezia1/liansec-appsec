"""Model connection for source and Agent auditing; penetration settings are native."""
import json
import os
from urllib.parse import urlsplit, urlunsplit

import httpx
from fastapi import HTTPException
from pydantic import BaseModel, Field

from backend.core.config import get_setting
from backend.db.models import AuditLog, SystemSetting

CHANNELS = {
    "source": ("anthropic", "claude_base_url", "claude_model", "claude_api_key"),
}
PROBE_MAX_TOKENS = 256


def classify_probe_response(channel, data):
    """Distinguish a valid but truncated reasoning response from a protocol mismatch."""
    channel_fields(channel)
    usable = False
    valid = False
    reasoning = False
    stop_reason = None
    if isinstance(data, dict):
        blocks = data.get("content")
        valid = isinstance(blocks, list) and (data.get("type") == "message" or data.get("role") == "assistant")
        if valid:
            usable = any(isinstance(block, dict) and (
                (block.get("type") == "text" and isinstance(block.get("text"), str) and block["text"].strip())
                or (block.get("type") == "tool_use" and block.get("name") and isinstance(block.get("input"), dict))
            ) for block in blocks)
            reasoning = any(isinstance(block, dict) and block.get("type") in ("thinking", "redacted_thinking") for block in blocks)
            stop_reason = data.get("stop_reason")
    if usable:
        return {"ok": True, "protocol_valid": True, "code": "PROBE_OK",
                "message": "简短模型请求成功；完整扫描效果仍需在实际任务中验证。"}
    if valid and stop_reason in ("max_tokens", "length", "model_context_window_exceeded"):
        return {"ok": False, "protocol_valid": True, "code": "PROBE_OUTPUT_LIMIT",
                "message": "协议回复格式有效，但短测试的输出预算已耗尽，尚未生成可显示的正文。请检查模型的思考模式与输出预算设置。"}
    if valid and reasoning:
        return {"ok": False, "protocol_valid": True, "code": "PROBE_REASONING_ONLY",
                "message": "协议回复格式有效，但模型只返回了思考内容，没有正文。请检查模型思考模式或网关的输出配置。"}
    if valid:
        return {"ok": False, "protocol_valid": True, "code": "PROBE_EMPTY_RESPONSE",
                "message": "协议回复格式有效，但模型没有返回正文或工具调用，请检查模型或网关的输出配置。"}
    return {"ok": False, "protocol_valid": False, "code": "PROBE_PROTOCOL_MISMATCH",
            "message": "服务返回了成功状态，但回复结构与此通道的协议不匹配，请检查网关协议。"}


class ChannelConfiguration(BaseModel):
    endpoint: str = Field(max_length=2048)
    model: str = Field(min_length=1, max_length=200)
    api_key: str | None = Field(default=None, max_length=4096)


class ModelMode(BaseModel):
    mode: str


def channel_fields(channel):
    if channel not in CHANNELS:
        raise HTTPException(404, "Unknown model channel")
    return CHANNELS[channel]


def normalize_endpoint(channel, endpoint):
    channel_fields(channel)
    endpoint = endpoint.strip().rstrip("/")
    try:
        parsed = urlsplit(endpoint)
        valid = parsed.scheme in ("http", "https") and parsed.hostname and not parsed.username and not parsed.password
        parsed.port  # Validate malformed/out-of-range ports too.
    except ValueError:
        valid = False
    if not valid or any(char.isspace() for char in endpoint):
        raise HTTPException(400, "请填写有效的 HTTP 或 HTTPS 基础地址，不要在地址中包含账号、密码或空白。")
    if parsed.query or parsed.fragment:
        raise HTTPException(400, "基础地址不能包含查询参数或 # 片段，请将 API Key 填在密钥栏。")
    path = parsed.path.rstrip("/")
    if path.lower().endswith(("/messages", "/chat/completions", "/responses", "/models")):
        raise HTTPException(400, "请填写基础地址，不要填写 messages、chat/completions、responses 或 models 的完整接口路径。")
    if path.endswith("/v1"):
        path = path[:-3]
    return urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))


def channel_state(channel):
    provider, endpoint_key, model_key, key_key = channel_fields(channel)
    endpoint = get_setting(endpoint_key, "") or ""
    model = get_setting(model_key, "") or ""
    has_key = bool(get_setting(key_key, ""))
    auth_type = get_setting("claude_auth_type", "api_key")
    configured = bool(endpoint and model and has_key and auth_type == "api_key")
    enabled = os.getenv("AI_EXTERNAL_ENABLED", "true").lower() == "true"
    mode = get_setting("local_ai_mode", "external" if enabled else "disabled")
    return {"channel": channel, "protocol": provider, "endpoint": endpoint, "model": model,
            "api_key_configured": has_key, "auth_type": auth_type, "configured": configured,
            "mode": mode, "external_enabled": enabled, "ready": mode == "external" and enabled and configured}


def connections_state():
    enabled = os.getenv("AI_EXTERNAL_ENABLED", "true").lower() == "true"
    return {"mode": get_setting("local_ai_mode", "external" if enabled else "disabled"),
            "external_enabled": enabled,
            "channels": {channel: channel_state(channel) for channel in CHANNELS}}


def write_settings(db, user, values, action, details):
    for key, value in values.items():
        row = db.query(SystemSetting).filter_by(key=key).first()
        if row:
            row.value = value
        else:
            db.add(SystemSetting(key=key, value=value, category="ai"))
    db.add(AuditLog(user_id=user.id, username=user.username, action=action,
                    resource_type="settings", details=json.dumps(details), success=True))
    db.commit()


def save_channel(channel, body, db, user):
    provider, endpoint_key, model_key, key_key = channel_fields(channel)
    endpoint = normalize_endpoint(channel, body.endpoint)
    model = body.model.strip()
    if not model or any(char.isspace() for char in model):
        raise HTTPException(400, "模型名称应为服务商提供的完整模型 ID，不能包含空白。")
    values = {endpoint_key: endpoint, model_key: model}
    if body.api_key and body.api_key.strip():
        key = body.api_key.strip()
        if key.lower().startswith("bearer ") or any(char.isspace() for char in key):
            raise HTTPException(400, "API Key 只填写密钥本身，不包含 Bearer 前缀或空白。")
        values[key_key] = key
    if not values.get(key_key) and not get_setting(key_key, ""):
        raise HTTPException(400, "首次配置此通道时请填写 API Key；已有密钥时留空保留。")
    values["claude_auth_type"] = "api_key"
    # Deliberately leave the other channel, the shared mode and legacy local_ai_* aliases intact.
    write_settings(db, user, values, "local.ai.channel.configure", {"channel": channel, "protocol": provider})
    return {"saved": True, "network_request_made": False, **channel_state(channel)}


async def probe_channel(channel):
    state = channel_state(channel)
    if not state["ready"]:
        raise HTTPException(409, "此通道尚未完整配置，或模型调用开关尚未开启。")
    endpoint = normalize_endpoint(channel, state["endpoint"])
    key = get_setting(channel_fields(channel)[3], "")
    url = endpoint + "/v1/messages"
    headers = {"x-api-key": key, "anthropic-version": "2023-06-01"}
    body = {"model": state["model"], "max_tokens": PROBE_MAX_TOKENS, "messages": [{"role": "user", "content": "Reply only OK."}]}
    try:
        async with httpx.AsyncClient(timeout=15, follow_redirects=False, trust_env=False) as client:
            response = await client.post(url, headers=headers, json=body)
    except httpx.TimeoutException:
        raise HTTPException(504, "模型服务在 15 秒内未返回，请检查服务状态或稍后重试。")
    except httpx.HTTPError:
        raise HTTPException(502, "无法连接此通道的模型服务，请检查基础地址和网络。")
    result = {"channel": channel, "protocol": state["protocol"], "http_status": response.status_code,
              "network_request_made": True, "ok": False}
    if not 200 <= response.status_code < 300:
        result["message"] = {401: "API Key 无效或已过期。", 403: "此密钥没有调用权限。",
                             404: "接口路径或模型不存在，请核对基础地址和模型 ID。",
                             429: "服务限流或额度不足，请检查服务商账户。"}.get(response.status_code, "模型服务返回错误，请检查服务状态。")
        return result
    try:
        result.update(classify_probe_response(channel, response.json()))
    except ValueError:
        result.update({"protocol_valid": False, "code": "PROBE_NON_JSON",
                       "message": "服务返回了成功状态，但响应不是有效的 JSON 模型消息，请检查网关地址与协议。"})
    result["max_output_tokens"] = PROBE_MAX_TOKENS
    return result
