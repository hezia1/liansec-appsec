"""Check the configured Anthropic-compatible model with a small text request."""

import json
import os
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def probe():
    model = os.environ.get("CLAUDE_MODEL", "")
    base_url = os.environ.get("ANTHROPIC_BASE_URL", "").rstrip("/")
    headers = {"Content-Type": "application/json", "anthropic-version": "2023-06-01"}
    if token := os.environ.get("CLAUDE_CODE_OAUTH_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"
    elif token := os.environ.get("ANTHROPIC_API_KEY"):
        headers["x-api-key"] = token
    if not (model and base_url and token):
        return {"status": "missing_configuration"}

    body = json.dumps({
        "model": model,
        "max_tokens": 64,
        "messages": [{"role": "user", "content": "Reply with only the word READY."}],
    }).encode()
    request = Request(f"{base_url}/v1/messages", data=body, headers=headers)
    for _ in range(2):
        try:
            with urlopen(request, timeout=20) as response:
                message = json.load(response)
            break
        except HTTPError as exc:
            failure = {"status": "http_error", "http_status": exc.code}
            if exc.code < 500:
                return failure
        except (URLError, TimeoutError):
            failure = {"status": "connection_error"}
        except ValueError:
            return {"status": "invalid_response"}
    else:
        return failure

    if not isinstance(message, dict) or message.get("type") != "message" or not message.get("id"):
        return {"status": "invalid_response"}
    content = message.get("content")
    if not isinstance(content, list):
        return {"status": "invalid_response"}
    answer = "".join(str(part.get("text") or "") for part in content if isinstance(part, dict))
    usage = message.get("usage")
    usage = usage if isinstance(usage, dict) else {}
    return {
        "status": "completed" if answer.strip() == "READY" else "unexpected_response",
        "response_model": message.get("model") or model,
        "input_tokens": usage.get("input_tokens"),
        "output_tokens": usage.get("output_tokens"),
    }


if __name__ == "__main__":
    print(json.dumps({"type": "mcp_model_probe", **probe()}))
