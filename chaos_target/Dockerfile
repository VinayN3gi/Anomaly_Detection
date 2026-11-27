FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir \
    fastapi>=0.110.0 \
    "uvicorn[standard]>=0.28.0" \
    cryptography>=42.0.0 \
    pydantic>=2.7.0 \
    python-dotenv>=1.0.0

COPY chaos_target/ /app/chaos_target/
COPY config/ /app/config/

EXPOSE 8080 8443 8081

HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8081/control/health || exit 1

CMD ["python", "-m", "chaos_target.server"]
