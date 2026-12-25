"""Prometheus metrics definitions and middleware."""

import time
from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

try:
    from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST
    PROMETHEUS_AVAILABLE = True
except ImportError:
    PROMETHEUS_AVAILABLE = False

if PROMETHEUS_AVAILABLE:
    # Scan metrics
    scan_duration_seconds = Histogram(
        "scan_duration_seconds",
        "Time spent executing scans",
        ["scan_type", "status"],
        buckets=[5, 10, 30, 60, 120, 300, 600],
    )
    scan_queue_depth = Gauge(
        "scan_queue_depth",
        "Number of pending/running scans",
    )
    scan_failure_total = Counter(
        "scan_failure_total",
        "Total number of failed scans",
        ["scan_type", "error_type"],
    )
    scan_findings_total = Counter(
        "scan_findings_total",
        "Total number of findings produced",
        ["severity", "source"],
    )
    active_scans = Gauge(
        "active_scans",
        "Number of currently running scans",
    )

    # HTTP metrics
    http_request_duration_seconds = Histogram(
        "http_request_duration_seconds",
        "HTTP request duration",
        ["method", "path", "status"],
        buckets=[0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0],
    )
    http_requests_total = Counter(
        "http_requests_total",
        "Total HTTP requests",
        ["method", "path", "status"],
    )


class PrometheusMiddleware(BaseHTTPMiddleware):
    """Middleware to track HTTP request metrics."""

    async def dispatch(self, request: Request, call_next) -> Response:
        if not PROMETHEUS_AVAILABLE:
            return await call_next(request)

        start = time.time()
        response = await call_next(request)
        duration = time.time() - start

        # Normalize path to avoid high cardinality
        path = request.url.path
        for prefix in ["/api/scans/", "/api/projects/", "/api/skills/", "/api/users/", "/api/findings/"]:
            if path.startswith(prefix) and len(path) > len(prefix):
                path = prefix + "{id}"
                break

        http_request_duration_seconds.labels(
            method=request.method,
            path=path,
            status=response.status_code,
        ).observe(duration)

        http_requests_total.labels(
            method=request.method,
            path=path,
            status=response.status_code,
        ).inc()

        return response


def get_metrics():
    """Return Prometheus metrics as text."""
    if not PROMETHEUS_AVAILABLE:
        return "# prometheus_client not installed\n"
    return generate_latest()


def get_metrics_content_type():
    """Return Prometheus content type."""
    if not PROMETHEUS_AVAILABLE:
        return "text/plain"
    return CONTENT_TYPE_LATEST
