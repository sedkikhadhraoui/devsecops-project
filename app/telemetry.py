"""Observability helpers: Prometheus metrics, JSON logs, OpenTelemetry traces."""
import json
import logging
import os
import sys
from datetime import datetime, timezone

from opentelemetry import trace
from prometheus_client import Counter, Gauge, Histogram

# ---------------------------------------------------------------- metrics
# Name kept from the first version so existing queries keep working
REQUEST_COUNT = Counter(
    "app_requests_total", "Total App HTTP Requests"
)
REQUEST_LATENCY = Histogram(
    "app_request_duration_seconds",
    "HTTP request latency in seconds",
    ["method", "endpoint"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5),
)
REQUEST_BY_STATUS = Counter(
    "app_http_responses_total",
    "HTTP responses by status class",
    ["endpoint", "status"],
)
REQUEST_ERRORS = Counter(
    "app_request_errors_total", "HTTP 5xx responses", ["endpoint"]
)
LOGIN_ATTEMPTS = Counter(
    "webmail_login_attempts_total", "Login attempts", ["result"]
)
EMAILS_SENT = Counter("webmail_emails_sent_total", "Emails sent")
SEARCHES = Counter("webmail_searches_total", "Mailbox searches")
ACTIVE_SESSIONS = Gauge(
    "webmail_active_sessions", "Users currently logged in"
)


# ---------------------------------------------------------------- logging
class JsonFormatter(logging.Formatter):
    """One JSON object per line, with trace_id so Loki can link to Tempo."""

    def format(self, record):
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        span_ctx = trace.get_current_span().get_span_context()
        if span_ctx.is_valid:
            entry["trace_id"] = format(span_ctx.trace_id, "032x")
            entry["span_id"] = format(span_ctx.span_id, "016x")
        entry.update(getattr(record, "extra_fields", {}))
        if record.exc_info:
            entry["exc"] = self.formatException(record.exc_info)
        return json.dumps(entry)


def setup_logging():
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(os.environ.get("LOG_LEVEL", "INFO"))
    # Werkzeug/gunicorn access logs are replaced by our own request log
    logging.getLogger("werkzeug").setLevel(logging.WARNING)


def log_event(logger, msg, level=logging.INFO, **fields):
    logger.log(level, msg, extra={"extra_fields": fields})


# ---------------------------------------------------------------- tracing
def setup_tracing(app):
    """Enabled only when an OTLP endpoint is configured (not in unit tests)."""
    endpoint = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT")
    if not endpoint:
        return
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import (
        OTLPSpanExporter,
    )
    from opentelemetry.instrumentation.flask import FlaskInstrumentor
    from opentelemetry.instrumentation.sqlite3 import SQLite3Instrumentor
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    resource = Resource.create(
        {"service.name": os.environ.get("OTEL_SERVICE_NAME", "webmail")}
    )
    provider = TracerProvider(resource=resource)
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    trace.set_tracer_provider(provider)
    SQLite3Instrumentor().instrument()
    FlaskInstrumentor().instrument_app(app, excluded_urls="metrics,health")
