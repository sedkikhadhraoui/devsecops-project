FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DB_PATH=/data/webmail.db

WORKDIR /app

COPY requirements.txt .
# Patch OS packages of the base image (fixes CVEs reported by Trivy)
RUN apt-get update && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir -r requirements.txt

COPY app.py telemetry.py ./
COPY templates ./templates
COPY static ./static

# Run as an unprivileged user
RUN useradd --uid 10001 --no-create-home webmail \
    && mkdir /data && chown webmail /data
USER webmail

EXPOSE 5000
HEALTHCHECK --interval=10s --timeout=3s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health')"

# One worker + threads: keeps prometheus_client metrics in a single process
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "8", \
     "--access-logfile", "-", "app:create_app()"]
