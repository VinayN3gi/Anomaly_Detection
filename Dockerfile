FROM python:3.12-slim

# Prevent Python from writing .pyc files and enable unbuffered output for logging
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LOG_FORMAT=json

WORKDIR /app

RUN groupadd --system --gid 10001 aiops \
    && useradd --system --uid 10001 --gid aiops --home-dir /app aiops

# Install system packages required for networking and PostgreSQL
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    gcc \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy and install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .
RUN mkdir -p /app/data /app/logs /app/models \
    && chown -R aiops:aiops /app/data /app/logs /app/models

# Expose default API port
EXPOSE 8000

USER 10001:10001

# Container healthcheck
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

# Run Alembic migrations before starting the API and background services
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn api.app:app --host 0.0.0.0 --port 8000 --workers 1 --timeout-graceful-shutdown 30"]

