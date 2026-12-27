# Hardened minimal production container for SOC-Shield Local Web App
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SOC_SHIELD_HOME=/data

# Create unprivileged user (UID 1000)
RUN groupadd -g 1000 socshield && useradd -u 1000 -g socshield -m -s /usr/sbin/nologin socshield \
    && mkdir -p /app /data && chown -R socshield:socshield /app /data

WORKDIR /app
COPY pyproject.toml README.md ./
COPY soc_shield ./soc_shield

# Minimal dependencies only (zero external bloat)
RUN pip install --no-cache-dir cryptography>=42.0 flask>=3.0 gunicorn>=22.0 \
    && chown -R socshield:socshield /app

USER socshield
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=3)"

CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "--threads", "4", "--timeout", "60", "soc_shield.web:create_app()"]
