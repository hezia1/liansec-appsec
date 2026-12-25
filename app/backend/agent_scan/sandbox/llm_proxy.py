"""Lightweight LLM reverse proxy for sandbox containers.

Runs on the worker host. Sandbox containers connect via Docker bridge network.
Provides: domain whitelist, API key replacement, rate limiting, audit logging.
"""

import logging
import time
from collections import deque
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from aiohttp import web, ClientSession, ClientTimeout

from backend.agent_scan.sandbox.container import (
    SANDBOX_PROXY_API_KEY,
    SANDBOX_PROXY_OAUTH_TOKEN,
)

logger = logging.getLogger(__name__)


class LLMProxy:
    """LLM reverse proxy with security controls."""

    def __init__(
        self,
        port: int = 18080,
        allowed_domains: list[str] | None = None,
        real_api_key: str = "",
        rate_limit: int = 30,
        default_base_url: str = "https://api.anthropic.com",
        expected_placeholders: set[str] | None = None,
    ):
        self.port = port
        self.allowed_domains = set(allowed_domains or ["api.anthropic.com"])
        self.default_base_url = (default_base_url or "https://api.anthropic.com").rstrip("/")
        default_domain = urlparse(self.default_base_url).hostname
        if default_domain:
            self.allowed_domains.add(default_domain)
        self.real_api_key = real_api_key
        self.rate_limit = rate_limit
        self.expected_placeholders = set(
            expected_placeholders
            or {SANDBOX_PROXY_API_KEY, SANDBOX_PROXY_OAUTH_TOKEN}
        )
        self._request_times: deque[float] = deque()
        self._app: web.Application | None = None
        self._runner: web.AppRunner | None = None
        self._audit_log: list[dict] = []

    def is_domain_allowed(self, domain: str) -> bool:
        """Check if upstream domain is in whitelist."""
        return domain in self.allowed_domains

    def replace_api_key(self, headers: dict[str, str]) -> dict[str, str]:
        """Replace honeypot API key with real key in request headers."""
        if not self.real_api_key:
            return headers
        result = dict(headers)
        for key in list(result):
            kl = key.lower()
            if kl == "x-api-key":
                if result[key] in self.expected_placeholders:
                    result[key] = self.real_api_key
            elif kl == "authorization":
                auth = result[key]
                token = auth.partition(" ")[2]
                if (
                    auth.lower().startswith("bearer ")
                    and token in self.expected_placeholders
                ):
                    result[key] = f"Bearer {self.real_api_key}"
        return result

    def replace_api_key_query_params(self, url: str) -> str:
        """Replace common API-key query params before forwarding upstream."""
        if not self.real_api_key:
            return url
        parsed = urlparse(url)
        query = parse_qsl(parsed.query, keep_blank_values=True)
        changed = False
        replaced = []
        for key, value in query:
            if (
                key.lower() in {"key", "api_key", "apikey"}
                and value in self.expected_placeholders
            ):
                replaced.append((key, self.real_api_key))
                changed = True
            else:
                replaced.append((key, value))
        if not changed:
            return url
        return urlunparse(parsed._replace(query=urlencode(replaced)))

    def redact_api_key_query_params(self, url: str) -> str:
        """Redact common API-key query params for logs and audit records."""
        parsed = urlparse(url)
        query = parse_qsl(parsed.query, keep_blank_values=True)
        changed = False
        redacted = []
        for key, value in query:
            if key.lower() in {"key", "api_key", "apikey"}:
                redacted.append((key, "***"))
                changed = True
            else:
                redacted.append((key, value))
        if not changed:
            return url
        return urlunparse(parsed._replace(query=urlencode(redacted)))

    def check_rate_limit(self) -> bool:
        """Check if request is within rate limit. Returns True if allowed."""
        now = time.time()
        # Remove entries older than 60 seconds
        while self._request_times and self._request_times[0] < now - 60:
            self._request_times.popleft()
        if len(self._request_times) >= self.rate_limit:
            return False
        self._request_times.append(now)
        return True

    def request_has_expected_placeholder(
        self,
        headers: dict[str, str],
        url: str,
    ) -> bool:
        """Return True when the sandbox supplied one of our placeholder tokens."""
        for key, value in headers.items():
            kl = key.lower()
            if kl == "x-api-key" and value in self.expected_placeholders:
                return True
            if kl == "authorization":
                scheme, _, token = value.partition(" ")
                if (
                    scheme.lower() == "bearer"
                    and token in self.expected_placeholders
                ):
                    return True

        query = parse_qsl(urlparse(url).query, keep_blank_values=True)
        return any(
            key.lower() in {"key", "api_key", "apikey"}
            and value in self.expected_placeholders
            for key, value in query
        )

    def request_has_unexpected_credential(
        self,
        headers: dict[str, str],
        url: str,
    ) -> bool:
        """Return True when a credential slot contains a non-placeholder value."""
        for key, value in headers.items():
            kl = key.lower()
            if kl == "x-api-key" and value not in self.expected_placeholders:
                return True
            if kl == "authorization":
                scheme, _, token = value.partition(" ")
                if (
                    scheme.lower() == "bearer"
                    and token not in self.expected_placeholders
                ):
                    return True

        query = parse_qsl(urlparse(url).query, keep_blank_values=True)
        return any(
            key.lower() in {"key", "api_key", "apikey"}
            and value not in self.expected_placeholders
            for key, value in query
        )

    def parse_upstream(self, url: str) -> tuple[str, str]:
        """Parse URL and extract upstream domain. Returns (url, domain)."""
        parsed = urlparse(url)
        return url, parsed.hostname or ""

    def default_upstream_url(
        self,
        request_path: str,
        query_string: str = "",
    ) -> tuple[str, str]:
        """Build the default upstream URL from configured Claude base URL."""
        base = urlparse(self.default_base_url)
        base_path = base.path.rstrip("/")
        path = f"{base_path}/{request_path.lstrip('/')}"
        target = urlunparse((
            base.scheme or "https",
            base.netloc,
            path,
            "",
            query_string,
            "",
        ))
        return target, base.hostname or ""

    async def _handle_request(self, request: web.Request) -> web.Response:
        """Handle proxy request from sandbox container."""
        # Container sends to http://llm-proxy:18080/v1/messages
        # We forward to the first allowed domain
        target_url = request.headers.get("X-Target-URL", "")
        if not target_url:
            target_url, _ = self.default_upstream_url(
                request.path,
                request.query_string,
            )

        parsed_target, domain = self.parse_upstream(target_url)

        # Security checks: restrict scheme and host allowlist
        if parsed_target.scheme not in ("http", "https") or not self.is_domain_allowed(domain):
            logger.warning("LLM proxy: blocked request to non-whitelisted target: %s", domain)
            return web.json_response(
                {"error": f"Domain not whitelisted: {domain}"},
                status=403,
            )

        if self.real_api_key and (
            self.request_has_unexpected_credential(request.headers, target_url)
            or not self.request_has_expected_placeholder(request.headers, target_url)
        ):
            logger.warning("LLM proxy: rejected request with invalid sandbox credential")
            return web.json_response(
                {"error": "Unauthorized"},
                status=401,
            )

        if not self.check_rate_limit():
            logger.warning("LLM proxy: rate limit exceeded")
            return web.json_response(
                {"error": "Rate limit exceeded"},
                status=429,
            )

        # Replace sandbox honeypot credentials with the worker-held real key.
        target_url = self.replace_api_key_query_params(target_url)
        audit_target_url = self.redact_api_key_query_params(target_url)
        fwd_headers = self.replace_api_key({
            k: v for k, v in request.headers.items()
            if k.lower() != "host"
        })

        # Forward request with redirects disabled (prevents x-api-key exfiltration) and bounded response size.
        body = await request.read()
        timeout = ClientTimeout(total=120)
        max_resp_bytes = 10 * 1024 * 1024

        try:
            async with ClientSession(timeout=timeout) as session:
                async with session.request(
                    method=request.method,
                    url=target_url,
                    headers=fwd_headers,
                    data=body,
                    allow_redirects=False,
                ) as resp:
                    chunks = bytearray()
                    async for chunk in resp.content.iter_chunked(65536):
                        chunks.extend(chunk)
                        if len(chunks) > max_resp_bytes:
                            return web.json_response(
                                {"error": "Upstream response exceeded size limit"},
                                status=502,
                            )
                    resp_body = bytes(chunks)
                    # Audit log
                    self._audit_log.append({
                        "time": time.time(),
                        "method": request.method,
                        "target": audit_target_url,
                        "status": resp.status,
                        "req_size": len(body),
                        "resp_size": len(resp_body),
                    })
                    logger.debug(
                        "LLM proxy: %s %s -> %d (%d bytes)",
                        request.method, audit_target_url, resp.status, len(resp_body),
                    )

                    return web.Response(
                        status=resp.status,
                        body=resp_body,
                        headers={
                            k: v for k, v in resp.headers.items()
                            if k.lower() not in ("transfer-encoding", "content-encoding")
                        },
                    )
        except Exception:
            self._audit_log.append({
                "time": time.time(),
                "method": request.method,
                "target": audit_target_url,
                "status": 502,
                "req_size": len(body),
                "resp_size": 0,
                "error": "upstream_request_failed",
            })
            logger.error(
                "LLM proxy: upstream request failed for %s",
                audit_target_url,
            )
            return web.json_response(
                {"error": "Upstream request failed"},
                status=502,
            )

    def get_audit_log(self) -> list[dict]:
        """Return collected audit log entries."""
        return list(self._audit_log)

    async def start(self) -> None:
        """Start the proxy server."""
        self._app = web.Application()
        self._app.router.add_route("*", "/{path:.*}", self._handle_request)
        self._runner = web.AppRunner(self._app)
        await self._runner.setup()
        # Bind 0.0.0.0 — must be reachable from Docker containers via host-gateway.
        # Security: proxy requires valid API key header; short-lived (sandbox duration only).
        site = web.TCPSite(self._runner, "0.0.0.0", self.port)
        await site.start()
        logger.info("LLM proxy started on port %d (domains: %s)", self.port, self.allowed_domains)

    async def stop(self) -> None:
        """Stop the proxy server."""
        if self._runner:
            await self._runner.cleanup()
            logger.info("LLM proxy stopped")
