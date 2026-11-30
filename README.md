# AIOps – Website Monitoring & Anomaly Detection Platform

[![Python](https://img.shields.io/badge/Python-3.12-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED.svg)](https://www.docker.com/)

A website monitoring and anomaly detection platform that probes authorized public or controlled test endpoints, stores detailed performance telemetry, and provides anomaly detection, evaluation, alerting, and incident workflows. Production readiness depends on deployment-specific security, backup, and operational validation.

---

## 1. Project Overview & Objectives

Traditional ping checks only report binary up/down status without revealing subtle performance degradation, DNS latency spikes, or impending SSL certificate expirations. The **AIOps Website Monitoring Platform** solves this by combining asynchronous active probing, anti-SSRF security boundaries, persistent telemetry collection, and background scheduling.

### Key Capabilities

1. **Hosting-Agnostic Monitoring:** Monitor authorized websites and web services without a cloud-provider dependency.
2. **Deep Telemetry Collection (Phase 2 Probing Engine):**
   - **Multi-Phase Probing:** 4-stage pipeline: (1) URL/SSRF Security Validation, (2) DNS Resolution, (3) TLS Handshake Inspection, (4) HTTP Streaming Telemetry.
   - **Isolated Timing Metrics:**
     - DNS Lookup Duration (`dns_lookup_ms` via `dnspython`)
     - TCP Connection Duration (`tcp_connect_ms`)
     - TLS Handshake Duration (`tls_handshake_ms` via `loop.start_tls` and `truststore`)
     - Time to First Byte (`ttfb_ms` via HTTPX streaming headers)
     - Content Download Duration (`download_ms`)
     - Total Request Duration (`total_time_ms`)
   - **Availability Determination:**
     - HTTP 2xx/3xx: `UP` (`is_success=True`)
     - HTTP 4xx: `UP` (`is_success=False`, client-side error)
     - HTTP 5xx: `DOWN` (`is_success=False`, server fault)
     - Timeouts / DNS Failures / Connection Refusals: `DOWN` (`is_success=False`)
   - **SSL/TLS Certificate Inspection:** Certificate validity, expiration date, and remaining days.
   - **Payload Size & Redirects:** Safe redirect following with per-hop SSRF validation, hop count, and response size guards.
   - **No Fabricated Data:** Unperformed or failed phases cleanly record `None` rather than fake values.
3. **Strict Network & Anti-SSRF Security:**
   - Prohibits private/link-local/loopback IP addresses (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `::1`).
   - Blocks cloud metadata endpoints (`169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`).
   - Prevents DNS rebinding by validating all resolved IP addresses before probing and passing pre-resolved IPs.
   - Enforces allowed schemes (`http`, `https`) and standard web ports (`80`, `443`, `8080`, `8443`).
   - Enforces minimum monitoring interval of 60 seconds.
4. **Asynchronous Background Scheduling:**
   - Powered by `APScheduler` (`AsyncIOScheduler`) with non-blocking execution.
   - Concurrency limits enforced via `asyncio.Semaphore` (configurable).
   - Overlap guard prevents duplicate concurrent probes for the same website.
5. **Storage Options:** SQLite for local development and tests; PostgreSQL / TimescaleDB for the Docker deployment, with website registry and telemetry using the same SQLAlchemy repository.

---

## 2. Architecture

```mermaid
flowchart TD
    User([User / Dashboard Client]) -->|Register / Query| API[FastAPI REST API Layer]
    API -->|Validate Security| Sec[Anti-SSRF Validation Engine]
    API -->|Persist registry / metadata| DB[(PostgreSQL / TimescaleDB)]
    
    subgraph Engine [Monitoring & Telemetry Engine]
        Sched[Background Scheduler] -->|Trigger Due Checks| Probe[Async Probe Worker]
        Probe -->|DNS / TCP / TLS / HTTP| Telemetry[Async Probe Engine]
    end
    
    Sched -.->|Query Due Sites| DB
    Probe -->|Store Metrics| DB
    
    subgraph ML [Feature and Detection Pipeline]
        DB --> Features[Feature Engineering]
        Features --> AD[Statistical and ML Detectors]
        AD --> Evaluation[Evaluation and MLflow]
        AD --> Alerts[Alerts and Incidents]
    end
    DB --> Grafana[Grafana Dashboards]
    API --> ML
```

---

## 3. Technology Stack

- **Runtime & Language:** Python 3.12 (Docker image and CI runtime)
- **Web API Framework:** [FastAPI](https://fastapi.tiangolo.com/) + [Uvicorn](https://www.uvicorn.org/)
- **HTTP Client:** [HTTPX](https://www.python-httpx.org/) (Asynchronous, HTTP/1.1 and HTTP/2)
- **DNS & Cryptography:** `dnspython`, `cryptography`
- **Scheduler:** `APScheduler` (Background periodic execution)
- **Database & ORM:** SQLite3 (dev), `SQLAlchemy` 2.0 async (`asyncpg` / `aiosqlite`), PostgreSQL / TimescaleDB (production)
- **Migrations:** `Alembic` (auto-generate, dialect-aware: SQLite ↔ PostgreSQL / TimescaleDB)
- **Data & Machine Learning:** `pandas`, `numpy`, `scikit-learn`, `statsmodels`, `ruptures`, `mlflow`
- **Containerization:** Docker, Docker Compose
- **Testing and CI:** `pytest`, `pytest-asyncio`, coverage, Black, Flake8, GitHub Actions

---

## 4. Project Structure

```text
api/                    # FastAPI app, versioned routers, auth and middleware
api/v1/                 # /api/v1 auth, user, health, and module aliases
monitoring/             # SSRF validation, DNS/TCP/TLS/HTTP probing
database/               # SQLAlchemy models, repositories, Timescale helpers
services/               # Website-management services
scheduler/              # Monitoring, feature, anomaly, and alert schedulers
feature_engineering/    # Causal telemetry feature processing
anomaly_detection/      # Statistical detectors and Isolation Forest
evaluation/             # Ground-truth evaluation and MLflow tracking
alerting/                # Rules, notification delivery, and incidents
chaos/ + chaos_target/   # Controlled fault engine and isolated target
monitoring/grafana/      # Provisioning and eight dashboards
alembic/versions/        # Ordered schema migrations through Phase 9
tests/                   # Unit, API, database, ML, security, and chaos tests
.github/workflows/       # CI checks, coverage, and Docker image builds
docker-compose.yml       # API, TimescaleDB, Grafana, target, optional proxy
DEMO_GUIDE.md            # Repeatable controlled-stack demonstration
```

---

## 5. Database Architecture (Phase 3)

### Table Design

| Table | Purpose | Backend |
|---|---|---|
| `monitoring_checks` | Legacy Phase 1/2 SQLite table (retained for backward compatibility) | SQLite / PostgreSQL |
| `monitoring_results` | Phase 3 production table with `UTCDateTime` support and TimescaleDB hypertable | PostgreSQL / TimescaleDB |
| `websites` | Website registry with activation status and configurable check interval | SQLite / PostgreSQL |

### TimescaleDB Hypertable

`monitoring_results` is converted to a **TimescaleDB hypertable** partitioned on the `timestamp` column with 1-day chunk intervals (`DEFAULT_CHUNK_INTERVAL = "1 day"`). This enables:
- Sub-second time-range queries across millions of rows
- Native percentile functions (`percentile_cont`)
- Automatic chunk compression and data retention

```sql
SELECT create_hypertable(
    'monitoring_results',
    'timestamp',
    chunk_time_interval => INTERVAL '1 day',
    if_not_exists => TRUE,
    migrate_data => TRUE
);
```

### Continuous Aggregates

Three materialized aggregate views are created with `WITH NO DATA` for fast dashboard queries:

| View | Interval | Columns Aggregated |
|---|---|---|
| `monitoring_results_1m` | 1 minute | `total_probes`, `successful_probes`, `failed_probes`, `p50_latency`, `p95_latency`, `p99_latency`, `avg_latency` |
| `monitoring_results_5m` | 5 minutes | Same columns |
| `monitoring_results_1h` | 1 hour | Same columns |

### Compression & Retention Policies

| Policy | Default | Environment Variable |
|---|---|---|
| Compress chunks older than | 7 days | `TIMESCALE_COMPRESSION_AGE` |
| Drop chunks older than | 30 days | `TIMESCALE_RETENTION_AGE` |

### Alembic Migrations

```bash
# Apply all migrations (creates tables, hypertable, continuous aggregates)
alembic upgrade head

# Roll back all migrations
alembic downgrade base

# Generate a new migration from model changes
alembic revision --autogenerate -m "describe your change"
```

> **Note:** The migration is dialect-aware. On SQLite it creates a standard integer PK table; on PostgreSQL it creates a composite `(id, timestamp)` PK required for hypertable partitioning.

### Async Repository Usage

```python
from datetime import datetime, timedelta, timezone
from database import AsyncMonitoringRepository

repo = AsyncMonitoringRepository()

# Save a probe result (dict or ProbeResult) with timestamp idempotency
result = await repo.save_monitoring_result(website_id=1, result=probe_result)

# Historical percentile query (P50 / P95 / P99)
end_time = datetime.now(timezone.utc)
start_time = end_time - timedelta(hours=24)
stats = await repo.get_website_statistics(
    website_id=1, start_time=start_time, end_time=end_time
)
# stats["p50_latency_ms"], stats["p95_latency_ms"], stats["p99_latency_ms"]

# Time-range slice
rows = await repo.get_results_by_time_range(
    website_id=1, start_time=start_time, end_time=end_time
)
```

### Production Startup with TimescaleDB

```bash
# 1. Start the full stack (API + TimescaleDB + Grafana)
docker compose up -d

# 2. Wait for TimescaleDB to be healthy
docker compose ps

# 3. Apply migrations against real PostgreSQL
$env:DATABASE_URL="postgresql://aiops_user:aiops_password@localhost:5432/aiops_monitoring"
alembic upgrade head

# 4. Verify hypertable was created
docker compose exec timescaledb psql -U aiops_user -d aiops_monitoring \
  -c "SELECT hypertable_name FROM timescaledb_information.hypertables;"

# 5. Start the API
python main.py --serve
```

---

## 6. Getting Started

### Local Setup (Virtual Environment)

1. **Clone the repository and enter directory:**
   ```bash
   git clone <repo-url>
   cd AIOps-Cloud-Infrastructure-Anomaly-Detection
   ```

2. **Create and activate a Python 3.12 virtual environment:**
   ```bash
   python -m venv venv
   # Windows PowerShell:
   .\venv\Scripts\Activate.ps1
   # Linux/macOS:
   source venv/bin/activate
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Initialize database and check environment:**
   ```bash
   python main.py
   ```

5. **Start the API server and background scheduler:**
   ```bash
   python main.py --serve
   # Or using uvicorn directly:
   uvicorn api.app:app --host 127.0.0.1 --port 8000 --reload
   ```

6. **Access Interactive API Documentation:**
   - Swagger UI: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)
   - ReDoc: [http://127.0.0.1:8000/redoc](http://127.0.0.1:8000/redoc)

---

### Docker & Docker Compose Setup

Run the full stack (FastAPI API, TimescaleDB, Grafana) with a single command:

```bash
docker compose up -d --build
```

- **API:** `http://localhost:8000`
- **TimescaleDB:** `localhost:5432`
- **Grafana:** `http://localhost:3000` (use `GRAFANA_ADMIN_USER` / `GRAFANA_ADMIN_PASSWORD`)

---

## Phase 10 Grafana Observability

Grafana is provisioned from `monitoring/grafana/` using the pinned
`grafana/grafana:11.4.0` image.

The provisioned dashboards are:

| Dashboard | Purpose |
|---|---|
| AIOps - Platform Overview | Platform health, website status, alerts, incidents, anomalies |
| AIOps - Website Availability | Probe success/failure, uptime, HTTP status and repeated failures |
| AIOps - Performance & Latency | DNS, TCP, TLS, TTFB, download and total latency percentiles |
| AIOps - SSL & DNS Monitoring | Certificate expiry, DNS latency and resolution failures |
| AIOps - ML Anomaly Detection | Detection methods, severity, scores and recent anomalies |
| AIOps - Alerts & Incidents | Incident lifecycle, alert volume and notification delivery |
| AIOps - ML Model Evaluation | Stored classification and operational evaluation metrics |
| AIOps - Chaos Engineering & Fault Analysis | Experiments, faults and ground-truth/detection correlation |

Grafana reads PostgreSQL directly through the `TimescaleDB` datasource. On first
TimescaleDB initialization, `001-grafana-readonly.sh` creates the dedicated
`GRAFANA_DB_USER` role and grants read-only table access. Dashboard JSON never
contains credentials.

Start the stack:

```bash
docker compose up -d --build
```

Open Grafana at `http://localhost:3000`. Configure these environment values before
starting Docker:

```dotenv
GRAFANA_ADMIN_USER=admin
GRAFANA_ADMIN_PASSWORD=<strong-password>
GRAFANA_DB_USER=grafana_readonly
GRAFANA_DB_PASSWORD=<strong-read-only-password>
POSTGRES_DB=aiops_monitoring
```

Provisioning files are located at:

- `monitoring/grafana/provisioning/datasources/datasource.yml`
- `monitoring/grafana/provisioning/dashboards/dashboard.yml`
- `monitoring/grafana/dashboards/*.json`

Existing monitoring, anomaly, evaluation, alert, incident, notification and chaos
tables are queried directly. Dashboards do not generate monitoring or ML data and
do not replace the Phase 8 alerting engine.

---

## Phase 9 API Security

The public API is available under `/api/v1`. Interactive OpenAPI documentation is served at `/docs`.

### Authentication

The first registered account is bootstrapped as `ADMIN`; later public registrations receive `USER`. Users can be promoted or disabled by an admin.

```bash
# Register
curl -X POST "http://127.0.0.1:8000/api/v1/auth/register" \
  -H "Content-Type: application/json" \
  -d '{"username":"<admin>","email":"<admin>@example.com","password":"<secure-password>"}'

# Login
curl -X POST "http://127.0.0.1:8000/api/v1/auth/login" \
  -H "Content-Type: application/json" \
  -d '{"username":"<admin>","password":"<secure-password>"}'
```

Send the access token with `Authorization: Bearer <access-token>`. Use `/api/v1/auth/refresh` to exchange a refresh token and `/api/v1/auth/logout` to revoke the current access token.

- `ADMIN`: manage users, websites, alert rules, incidents, notifications, model training, evaluations, and chaos experiments.
- `USER`: manage owned websites and permitted operational actions.
- `VIEWER`: read-only access to permitted monitoring data.

Set `AUTH_REQUIRED=true` in production. Configure `JWT_SECRET_KEY`, token lifetimes, CORS origins, body limits, and per-endpoint rate limits using `.env.example` as the template.

Database migrations:

```bash
alembic upgrade head
```

Docker Compose runs in production mode by default. Copy `.env.example` to `.env`,
replace its placeholders with strong, unique values, and set `AUTH_REQUIRED=true`.
At startup the API rejects production configuration with disabled auth, a weak
JWT/database/chaos secret, or a non-PostgreSQL database. The API container runs
`alembic upgrade head` before starting one Uvicorn worker; do not scale API workers
or replicas while the in-memory rate limiter and APScheduler are process-local.

The built-in rate limiter is process-local. Multi-worker deployments require a shared Redis-style backend for globally consistent limits.

### Health and Error Responses

- `GET /api/v1/health/live`: process liveness.
- `GET /api/v1/health/ready`: database readiness.
- `GET /api/v1/health/components`: dependency component status.

API failures use a consistent envelope:

```json
{
  "success": false,
  "error": {
    "code": "RESOURCE_NOT_FOUND",
    "message": "The requested resource was not found",
    "details": null
  }
}
```

---

## 7. REST API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | Service health status |
| `POST` | `/api/v1/websites` | Register a new website for continuous monitoring |
| `GET` | `/api/v1/websites` | List all registered websites and latest check status |
| `GET` | `/api/v1/websites/{id}` | Get website metadata and aggregated performance statistics |
| `PATCH` | `/api/v1/websites/{id}` | Update monitoring interval, name, or active status |
| `DELETE` | `/api/v1/websites/{id}` | Delete website and historical metrics |
| `POST` | `/api/v1/websites/{id}/check` | Trigger an immediate on-demand probe |
| `GET` | `/api/v1/websites/{id}/metrics` | Retrieve time-series historical telemetry data |
| `GET` | `/api/v1/websites/{id}/stats` | Get aggregate uptime percentage, average TTFB, and latency |

### Example: Register a Website

```bash
curl -X POST "http://127.0.0.1:8000/api/v1/websites" \
     -H "Content-Type: application/json" \
     -H "Authorization: Bearer <access-token>" \
     -d '{"url": "https://example.com", "name": "Example Prod", "check_interval": 60}'
```

### Example Response:

```json
{
  "id": 1,
  "url": "https://example.com/",
  "name": "Example Prod",
  "check_interval": 60,
  "is_active": true,
  "created_at": "2026-03-01T12:00:00Z",
  "latest_check": {
    "is_up": true,
    "status": "UP",
    "http_status_code": 200,
    "response_time_ms": 45.2,
    "ttfb_ms": 28.1,
    "dns_time_ms": 8.4,
    "ssl_valid": true,
    "ssl_days_remaining": 280,
    "response_size_bytes": 1256,
    "redirect_count": 0
  }
}
```

---

## 8. Phase 4: Chaos Engineering & Controlled Fault Injection

### Purpose & Safety Boundaries

Phase 4 adds **controlled chaos engineering** to validate the monitoring engine end-to-end and generate **exact UTC ground-truth labels** for training and evaluating future AIOps anomaly detection models.

**Strict Security Restrictions:**
- **Controlled Targets Only:** Fault injection is strictly restricted via `CHAOS_ALLOWED_HOSTS` (default: `chaos-target,chaos-target-proxy,toxiproxy`). Attempting to create chaos experiments targeting public URLs (such as `https://example.com`) or non-allowlisted hosts is rejected with `HTTP 403`.
- **Authenticated Control Plane:** All `/api/chaos/*` endpoints and `/control/*` target endpoints require a valid `X-Chaos-Token` or `Authorization: Bearer <CHAOS_API_TOKEN>` credential (and fail with `HTTP 403` when `CHAOS_ENABLED=false`).
- **Private Keys Excluded from Git:** Ephemeral test TLS private keys generated for SSL experiments reside strictly in gitignored `data/chaos_certs/` (`*.key`, `*.pem`, `*.crt`).
- **Zero Synthetic Monitoring Corruption:** `ChaosEngine` never edits `monitoring_results`. Every latency spike, HTTP 5xx, TLS error, and connection failure is independently observed by the Phase 2 monitoring engine.

### Test Website Architecture (`chaos-target`)

`chaos_target` runs inside Docker Compose on the isolated `aiops-network` bridge with no public ports exposed:
- **Port `8080` (HTTP) / `8443` (HTTPS):** Monitored website endpoints (`GET /`, `GET /health`, `GET /status`, plus internal `GET /_live`).
- **Port `8081` (Control Plane):** Authenticated internal control API (`POST /control/fault`, `POST /control/ssl`, `POST /control/connection`, `POST /control/reset`) that injects faults and resets the service cleanly even when port `8080`/`8443` listeners are shut down for outage simulation.
- **Optional Toxiproxy (`toxiproxy`):** Isolated container proxy mapping internal port `8082` to `chaos-target:8080` (`chaos/toxiproxy.json`) with control port `8474` restricted to `aiops-network`.

### Available Fault Types & Scenarios

| Fault Type | Ground-Truth Label | Capabilities |
|---|---|---|
| `baseline_normal` | `NORMAL` | Clean baseline without faults |
| `latency` | `HIGH_LATENCY` | Fixed delay or random latency within `[min_latency_ms, max_latency_ms]` |
| `http_error` | `HTTP_ERROR` | HTTP `500`, `502`, `503` with configurable `error_rate` and `burst_count` |
| `performance_degradation` | `PERFORMANCE_DEGRADATION` | Gradual linear latency ramp (`start_latency_ms` → `target_latency_ms`) |
| `connection_failure` | `CONNECTION_FAILURE` | Controlled HTTP/HTTPS listener stop/start or Toxiproxy outage |
| `ssl_anomaly` | `SSL_ANOMALY` | Test-only `expired`, `almost_expired`, or `valid` X.509 certificates |

> **SSL Validation Behavior:** By default, Python's system trust store rejects untrusted self-signed certificates with `SSLCertVerificationError` (`ssl_valid=False`). When using `TestCertificateManager`, expired certs trigger `SSLCertVerificationError` / `SSLCertificateExpiredError`, and restoring `"valid"` restores normal TLS handshakes.

Predefined scenario presets (`GET /api/chaos/scenarios`):
1. `normal_baseline`
2. `latency_spike`
3. `http_error_burst`
4. `gradual_degradation`
5. `connection_outage`
6. `ssl_expiration`
7. `mixed_faults` (sequential multi-fault campaign with per-step ground-truth windows)

### Ground-Truth Labeling & Database Schema

Created via Alembic migration [002_phase4_chaos_tables.py](alembic/versions/002_phase4_chaos_tables.py):
- `chaos_experiments`: Experiment metadata, target website FK, lifecycle `status` (`PENDING`, `RUNNING`, `COMPLETED`, `FAILED`, `CANCELLED`), `planned_*` timestamps, and `actual_*` execution timestamps.
- `chaos_events`: Append-only per-fault execution records containing `fault_uuid`, `experiment_id`, `website_id`, `fault_type`, `fault_parameters`, `scheduled_*` vs `actual_*` UTC timestamps, `ground_truth_label`, and `severity`.
- **Overlap Classification:** `ChaosRepository.classify_probe_timestamp(website_id, ts)` checks whether a probe timestamp falls within an executed anomalous event `[actual_start_time, actual_end_time]`, returning `NORMAL` for periods outside faults and for `baseline_normal` windows. `ChaosRepository.get_labeled_monitoring_results()` joins `monitoring_results` with `chaos_events`.

### Chaos REST API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/chaos/scenarios` | List predefined chaos scenarios |
| `POST` | `/api/chaos/experiments` | Create experiment from scenario preset or custom faults |
| `GET` | `/api/chaos/experiments` | List chaos experiments |
| `GET` | `/api/chaos/experiments/{experiment_id}` | Get experiment and child fault events |
| `POST` | `/api/chaos/experiments/{experiment_id}/start` | Start a pending experiment (`?wait_for_completion=true` optional) |
| `POST` | `/api/chaos/experiments/{experiment_id}/cancel` | Cancel experiment and immediately recover test service |
| `GET` | `/api/chaos/events` | List individual fault events |
| `GET` | `/api/chaos/events/{event_id}` | Get single fault event |
| `GET` | `/api/chaos/labels` | Query executed ground-truth anomaly windows |
| `GET` | `/api/chaos/labels/website/{website_id}` | Query ground-truth labels for a website |
| `GET` | `/api/chaos/labels/website/{website_id}/classify` | Classify a probe timestamp against fault windows |
| `GET` | `/api/chaos/labels/website/{website_id}/dataset` | Join `monitoring_results` with `chaos_events` labels |

### Docker Startup & Example Experiment

```bash
# Start full stack (API, TimescaleDB, Grafana, Chaos Target, Toxiproxy)
docker compose up -d --build

# Shutdown cleanly
docker compose down
```

Set `CHAOS_API_TOKEN` in your shell to the secret in your private `.env` before
using these service-token examples; never use the token shown by development
defaults or commit an actual token.

Register controlled target and launch a latency experiment:
```bash
# 1. Register the controlled internal test service
curl -X POST "http://127.0.0.1:8000/api/v1/websites" \
     -H "Content-Type: application/json" \
     -H "X-Chaos-Token: $CHAOS_API_TOKEN" \
     -d '{"url": "http://chaos-target:8080", "name": "Chaos Target", "check_interval": 60}'

# 2. Create a latency spike experiment (authenticated)
curl -X POST "http://127.0.0.1:8000/api/chaos/experiments" \
     -H "Content-Type: application/json" \
     -H "X-Chaos-Token: $CHAOS_API_TOKEN" \
     -d '{"website_id": 1, "scenario_name": "latency_spike", "scenario_overrides": {"latency_ms": 2000, "duration_seconds": 180}}'

# 3. Start experiment 1
curl -X POST "http://127.0.0.1:8000/api/chaos/experiments/1/start" \
     -H "X-Chaos-Token: $CHAOS_API_TOKEN"

# 4. Retrieve labeled monitoring telemetry
curl -H "X-Chaos-Token: $CHAOS_API_TOKEN" \
     "http://127.0.0.1:8000/api/chaos/labels/website/1/dataset"
```

---

## 9. Phase 5: Metrics Processing & Feature Engineering

Phase 5 adds a deterministic, strictly causal feature-engineering pipeline (`feature_engineering/`) that transforms raw `monitoring_results` telemetry into ML-ready numerical feature vectors stored in `website_features`:

### Pipeline Stages
1. **Preprocessing (`preprocessing.py`)**: Validates UTC timestamps and HTTP status codes, deduplicates `(website_id, timestamp)` records, drops invalid/negative timings while **preserving NULLs** (never zero-filling missing optional metrics), and classifies failed probes (timeouts, connection failures, DNS failures, HTTP 5xx).
2. **Time-Window Aggregation (`aggregation.py`)**: Aggregates cleaned probes into epoch-aligned UTC windows (default: `60s`, `300s`, `900s`), computing latency means, `P50`/`P95`/`P99`/`min`/`max`/`std`, availability rates, HTTP 4xx/5xx counts, timeout/connection failures, SSL expiry summaries, and DNS failures.
3. **Causal Rolling & Degradation Features (`rolling_features.py`)**: Computes multi-horizon rolling statistics (`300s`, `900s`, `3600s`) using only current and past observations (`t <= t_i`), plus prior-baseline Z-scores (`t < t_i`), percentage changes, consecutive latency increases, consecutive failed probes, and failure-rate trends.
4. **Statistical & Log Transformations (`statistical_features.py`, `transformation.py`)**: Computes causal EWMA (`ewma_ttfb_ms`, `ewma_total_time_ms`, `ewma_failure_rate`) and `log1p`-transformed latency features (`log_mean_ttfb_ms`, `log_mean_total_time_ms`, `log_p95_total_time_ms`, `log_max_total_time_ms`).
5. **Ground-Truth Label Isolation (`feature_pipeline.py`, `feature_validation.py`)**: Aligns Phase 4 executed chaos events (`actual_start_time`..`actual_end_time`) onto `ground_truth_labels`, `primary_ground_truth_label`, and `is_anomalous` **strictly as metadata**. `ML_INPUT_FEATURE_COLUMNS` (47 features) enforces that IDs, timestamps, and ground-truth labels never enter ML inputs.
6. **Idempotent Persistence (`database/feature_repository.py`)**: Upserts into `website_features` keyed by `(website_id, window_start, window_duration, feature_version)`.

### Feature Engineering API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/features/statistics` | Aggregate counts, label distribution, and latest window timestamp |
| `GET` | `/api/features/latest` | Latest engineered feature records across all websites |
| `GET` | `/api/features/website/{website_id}` | Latest feature windows for a specific website |
| `GET` | `/api/features/website/{website_id}/history` | Paginated historical feature windows by date range and duration |
| `POST` | `/api/features/process` | Trigger feature pipeline processing (requires `X-Chaos-Token` or `Authorization: Bearer`) |

### Triggering Feature Processing

```bash
curl -X POST "http://127.0.0.1:8000/api/features/process" \
     -H "Content-Type: application/json" \
     -H "X-Chaos-Token: $CHAOS_API_TOKEN" \
     -d '{"window_durations": [60, 300, 900], "reprocess": false}'
```

---

## 10. Phase 6: ML-Based Anomaly Detection

Phase 6 implements a modular, unsupervised & statistical anomaly detection engine (`anomaly_detection/`) operating on Phase 5 `website_features` windows while strictly excluding ground-truth labels (`is_anomalous`, `ground_truth_labels`) from ML inputs.

### Architecture

```text
Phase 2 Monitoring Data → Phase 3 Historical DB → Phase 5 Feature Engineering (website_features)
                                                              ↓
                                              Phase 6 Anomaly Detection Engine
                                   [Threshold | Z-Score | EWMA | Isolation Forest | STL | Change-Point]
                                                              ↓
                                     anomaly_detections & anomaly_models DB → FastAPI (/api/anomalies/*, /api/models/*)
```

### Implemented Detectors

| Family | Detector | Description |
| :--- | :--- | :--- |
| `rule_threshold` | **Static Threshold Baseline** | Configurable rules for total latency, HTTP 5xx error rate, failure rate, SSL expiry days, and DNS failure counts |
| `statistical_zscore` | **Rolling Z-Score** | Causal Z-score `(X - μ) / σ` across latency and error metrics using strictly prior observations |
| `statistical_ewma` | **EWMA Deviation** | Compares current latency/failure rates against smoothed Phase 5 EWMA baselines |
| `ml_isolation_forest` | **Isolation Forest** | Primary multivariate unsupervised ML detector trained on 26 validated Phase 5 numerical features (`scikit-learn`, `joblib` + JSON sidecar) |
| `seasonal_stl` | **STL Seasonal Residual** | `statsmodels` STL decomposition isolating seasonal residual spikes when sufficient history exists |
| `structural_changepoint` | **Change-Point Detection** | `ruptures` PELT L2 structural break detector identifying regime shifts in latency/failure series |

> **Score Semantics:** `IsolationForestDetector` returns `decision_function(X)` scores (negative = anomaly, positive = normal). Anomaly scores are **NOT** calibrated probabilities.

### Training & Detection Commands

```bash
# 1. Train Isolation Forest model (chronological 80/20 split, no label leakage)
curl -X POST "http://127.0.0.1:8000/api/models/isolation-forest/train" \
     -H "Content-Type: application/json" \
     -H "X-Chaos-Token: $CHAOS_API_TOKEN" \
     -d '{"window_duration": 60, "train_ratio": 0.8}'

# 2. Run anomaly detection for website 1
curl -X POST "http://127.0.0.1:8000/api/anomalies/detect" \
     -H "Content-Type: application/json" \
     -H "X-Chaos-Token: $CHAOS_API_TOKEN" \
     -d '{"website_id": 1, "window_duration": 60}'
```

### Anomaly & Model API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/anomalies/detect` | Trigger anomaly detection for one or all active websites (authenticated) |
| `GET` | `/api/anomalies/latest` | Latest anomaly detection records across websites |
| `GET` | `/api/anomalies/statistics` | Aggregate anomaly counts by severity and detection method |
| `GET` | `/api/anomalies/website/{website_id}` | Paginated anomaly detections for a specific website |
| `POST` | `/api/models/isolation-forest/train` | Train and register a new versioned Isolation Forest model (authenticated) |
| `GET` | `/api/models` | List registered anomaly detection models and metadata |
| `GET` | `/api/models/{model_id}/status` | Active model readiness and artifact availability for a trained model |

---

## 11. Phase 7: Model Evaluation, Experiment Tracking & MLflow Integration

### Why Model Evaluation Is Necessary

In AIOps website monitoring, accuracy alone is misleading because normal traffic vastly outnumbers anomalies. A model that always predicts `NORMAL` can achieve >95% accuracy while missing every outage. Phase 7 (`evaluation/`) evaluates all Phase 6 detectors against Phase 4 ground-truth fault windows using both **classification** and **operational** metrics, while tracking reproducible experiments in **MLflow**.

### Classification Metrics & Confusion Matrix

- **Confusion Matrix:** `TP` (anomaly detected), `TN` (normal window classified normal), `FP` (normal window falsely flagged), `FN` (missed anomaly).
- **Precision (`TP / (TP + FP)`):** Fraction of raised alerts that were real faults (measures alert trustworthiness).
- **Recall (`TP / (TP + FN)`):** Fraction of anomalous windows detected (measures outage coverage).
- **F1-Score (`2 * P * R / (P + R)`):** Harmonic balance of Precision and Recall.
- **Additional Metrics:** Specificity (`TN / (TN + FP)`), False Positive Rate (`FP / (FP + TN)`), False Negative Rate, Balanced Accuracy, Matthews Correlation Coefficient (MCC), and per-class Precision/Recall. Missing classes and zero denominators are handled safely without silent errors.

### Window-Level vs. Event-Level Evaluation & Operational Metrics

- **Window-Level Evaluation:** Scores each time window (e.g., `60s`) independently against aligned Phase 4 `ChaosEvent` labels. Unlabeled periods are **never** auto-labeled as `NORMAL` and are tracked separately in `evaluation_coverage`.
- **Event-Level Evaluation:** Treats each Phase 4 fault incident as a single operational episode. By default, 1-to-1 chronological greedy matching prevents one prediction from satisfying multiple independent events.
- **Detection Delay:** `First Detection Timestamp - Actual Fault Start Timestamp` (reported as mean, median, P95, max, and per fault category).
- **False Alerts per Week:** Consecutive false-positive detections within `EVALUATION_FALSE_ALERT_GAP_SECONDS` (default `300s`) are grouped into a single incident and normalized by monitored website-weeks.
- **Fault-Category Evaluation:** Separate metrics for `HIGH_LATENCY`, `HTTP_ERROR`, `CONNECTION_FAILURE`, `SSL_ANOMALY`, and `PERFORMANCE_DEGRADATION`.

### Chronological Splitting & Data Leakage Prevention

1. **Train (earliest 60%) / Validation (next 20%) / Test (latest 20%):** Sorted strictly by `(window_start, website_id)` with zero random shuffling.
2. **Validation-Only Tuning:** Thresholds and `IsolationForest` contamination are tuned strictly on the validation slice using a multi-criteria selection objective (`F1`, `Recall`, `Event Detection Rate`, minus `False Alerts/Week` and `Median Delay` penalties).
3. **Retrospective Separation:** Retrospective detectors (e.g. retrospective `ChangePointDetector`) are tagged `is_retrospective=True` and never ranked as real-time online winners.

### MLflow Setup & Usage

Phase 7 defaults to a local SQLite tracking store (`MLFLOW_TRACKING_URI=sqlite:///data/mlflow.db`). You can point it at a separately managed MLflow server if desired; the Compose stack does not start one:

```bash
# Start local MLflow UI & tracking server
mlflow server --host 127.0.0.1 --port 5000 --backend-store-uri sqlite:///data/mlflow.db --default-artifact-root ./data/mlruns

# Point the platform at the server
export MLFLOW_TRACKING_URI=http://127.0.0.1:5000
export MLFLOW_EXPERIMENT_NAME=website-anomaly-detection
```

### Running Evaluations & Exporting Reports

```bash
# Run evaluation on persisted Phase 6 predictions
curl -X POST "http://127.0.0.1:8000/api/evaluation/run" \
     -H "Content-Type: application/json" \
     -H "X-Chaos-Token: $CHAOS_API_TOKEN" \
     -d '{"website_id": 1, "window_duration": 60, "mode": "persisted"}'

# Compare all detectors and export CSV/JSON reports
curl -H "X-Chaos-Token: $CHAOS_API_TOKEN" \
     "http://127.0.0.1:8000/api/evaluation/comparison"
curl -H "X-Chaos-Token: $CHAOS_API_TOKEN" \
     "http://127.0.0.1:8000/api/evaluation/export?format=csv&report_type=comparison" -o comparison.csv
```

### Evaluation & MLflow API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/evaluation/run` | Execute evaluation (`persisted` or `chronological` mode) and log to MLflow (authenticated) |
| `GET` | `/api/evaluation/runs` | List persisted `evaluation_runs` with pagination |
| `GET` | `/api/evaluation/runs/{run_id}` | Get metadata for a specific evaluation run |
| `GET` | `/api/evaluation/runs/{run_id}/metrics` | Get classification, operational, and fault-category metrics for a run |
| `GET` | `/api/evaluation/comparison` | Live multi-detector comparison report |
| `GET` | `/api/evaluation/fault-categories` | Per-fault-category evaluation breakdown |
| `GET` | `/api/evaluation/export` | Export evaluation report as JSON or CSV (`comparison`, `fault_categories`, `detection_delay`, `false_alerts`) |
| `GET` | `/api/mlflow/experiments` | List MLflow tracking experiments |
| `GET` | `/api/mlflow/runs/{run_id}` | Retrieve MLflow run parameters, metrics, and tags |

---

## 12. Phase 8: Smart Alerting & Incident Management

### Alerting Architecture

```text
Website Monitoring
        ↓
Feature Engineering
        ↓
ML Anomaly Detection
        ↓
Alert Rule Engine
        ↓
N-of-M Confirmation
        ↓
Incident Management
        ↓
Notification System
        ↓
Recovery Detection
        ↓
Incident Resolution
```

### Anomalies vs. Alerts vs. Incidents
- **Anomaly (`anomaly_detections`):** A single window-level statistical or ML deviation from Phase 6.
- **Alert (`alerts`):** A rule-matched, confirmed anomaly trigger (via `single`, `n_of_m`, `consecutive`, or `detector_agreement` confirmation) with severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
- **Incident (`incidents`):** An ongoing operational episode grouping related alerts by `(website_id, alert_category)` across an active lifecycle: `OPEN → ACKNOWLEDGED → RESOLVED` (with `SUPPRESSED` alert audit tracking and automatic reopening on recurring faults).

### False-Positive Reduction, Suppression & Recovery
- **N-of-M Confirmation:** Evaluates only completed windows (default `3` of last `5` windows, with severity-specific overrides e.g. `2/3` for `CRITICAL`) and never treats missing telemetry as healthy.
- **Duplicate Suppression:** Suppresses repeat notifications during an active incident within `ALERT_COOLDOWN_SECONDS` (default `300s`), while bypassing cooldown if severity escalates and preserving suppressed alert records.
- **Recovery Detection:** Resolves active incidents only after `INCIDENT_RECOVERY_CONSECUTIVE_PROBES` (default `3`) consecutive healthy probes matching category rules (availability, latency, HTTP errors, SSL) and zero active post-incident anomalies.

### Notification Channels & Background Processing
- **In-App (`NOTIFICATIONS_IN_APP_ENABLED=true`):** Persisted in `notifications` with read/unread tracking (`GET /api/notifications/unread`, `POST /api/notifications/{id}/read`).
- **Email (`NOTIFICATIONS_EMAIL_ENABLED=true`):** Configurable SMTP with TLS (`SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_SENDER`, `ALERT_EMAIL_RECIPIENTS`).
- **Slack (`NOTIFICATIONS_SLACK_ENABLED=true`):** Async webhook delivery (`SLACK_WEBHOOK_URL`); webhook URLs are masked in logs, DB records, and API responses.
- **Background Scheduler (`AlertingScheduler`):** Controlled via `ALERTING_SCHEDULER_ENABLED` / `ALERTING_INTERVAL`, runs separately from the 60s website probe scheduler with bounded notification retries (`NOTIFICATION_MAX_RETRIES`).

### Example Alert & Incident Records

```json
{
  "incident_id": "INC-1-A4F91B2C",
  "website_id": 1,
  "alert_category": "ml_anomaly",
  "severity": "HIGH",
  "status": "OPEN",
  "primary_detection_method": "isolation_forest",
  "affected_metrics": ["mean_total_time_ms"],
  "occurrence_count": 2
}
```

### Alerting, Incident & Notification API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST/GET` | `/api/alert-rules` | Create or list alert rules (global or per-website) |
| `GET/PATCH/DELETE` | `/api/alert-rules/{rule_id}` | Inspect, update, or delete an alert rule |
| `GET` | `/api/alerts`, `/api/alerts/statistics` | Query confirmed/suppressed alerts and aggregate stats |
| `GET` | `/api/incidents`, `/api/incidents/active` | List all or active (`OPEN`/`ACKNOWLEDGED`) incidents |
| `POST` | `/api/incidents/{id}/acknowledge`, `/resolve` | Manually acknowledge or resolve an incident (authenticated) |
| `GET` | `/api/incidents/{id}/events` | Retrieve incident lifecycle audit trail (`incident_events`) |
| `GET` | `/api/notifications`, `/api/notifications/unread` | List notification history or unread in-app inbox |
| `POST` | `/api/notifications/{id}/read`, `/test` | Mark notification read or test a channel (authenticated) |
| `POST` | `/api/alerting/process` | Trigger alert evaluation, incident grouping & recovery check (authenticated) |

### Running Alert Processing & Testing Notifications

```bash
# Trigger Phase 8 alert processing
curl -X POST "http://127.0.0.1:8000/api/alerting/process" \
     -H "Content-Type: application/json" \
     -H "X-Chaos-Token: $CHAOS_API_TOKEN" \
     -d '{"website_id": 1, "window_duration": 60}'

# Test in-app / email / slack notification channel
curl -X POST "http://127.0.0.1:8000/api/notifications/test" \
     -H "Content-Type: application/json" \
     -H "X-Chaos-Token: $CHAOS_API_TOKEN" \
     -d '{"channel": "in_app"}'
```

---

## 13. Running the Test Suite

Execute the test suite:

```bash
python -m pytest -q
```

The test suite covers:
- Project directories and required dependencies (`test_setup.py`)
- Anti-SSRF boundary enforcement and URL normalization (`test_security.py`)
- Real-time HTTP/DNS/SSL probe behavior and error classification (`test_monitoring_engine.py`)
- SQLite persistence, hypertable queries, and uptime aggregations (`test_database.py`)
- FastAPI endpoints, error handling, and status codes (`test_api.py`)
- Scheduler due-time interval evaluation and dispatching (`test_scheduler.py`)
- Async repository CRUD, percentile statistics, and time-range queries (`test_async_repository.py`)
- TimescaleDB connection validation, DDL generation, and graceful skip on SQLite (`test_timescaledb.py`)
- Controlled chaos test website fault injection, SSL cert swap, and reset (`test_chaos_target.py`)
- ChaosEngine execution, fault scheduler, crash recovery, and ground-truth labels (`test_chaos_engine_and_labels.py`)
- Authenticated `/api/chaos/*` endpoints and target allowlist enforcement (`test_chaos_api.py`)
- Phase 5 raw telemetry preprocessing, NULL preservation, and deduplication (`test_feature_preprocessing.py`)
- Time-window aggregation, percentiles, rates, and epoch bucketing (`test_feature_aggregation.py`)
- Causal rolling statistics, Z-scores, EWMA, and log1p transforms (`test_feature_rolling.py`)
- End-to-end feature pipeline, ground-truth label isolation, and idempotent upsert (`test_feature_pipeline.py`)
- Feature engineering `/api/features/*` API endpoints and authentication (`test_feature_api.py`)
- Phase 6 statistical, rule-based, STL, and change-point detectors (`test_anomaly_detectors.py`)
- Isolation Forest training, joblib versioning, chronological split, and ML leakage guards (`test_isolation_forest_and_models.py`)
- Central `AnomalyDetectionEngine`, `AnomalyRepository`, `AnomalyDetectionScheduler`, and `/api/anomalies/*` & `/api/models/*` API (`test_anomaly_engine_and_api.py`)
- Phase 7 evaluation dataset construction, event matching, classification & operational metrics (`test_evaluation_metrics_and_matching.py`)
- Phase 7 `ExperimentRunner`, MLflow tracking, CSV/JSON reports, DB persistence, and `/api/evaluation/*` & `/api/mlflow/*` API (`test_evaluation_runner_mlflow_and_api.py`)
- Phase 8 alert rules, N-of-M/consecutive/agreement confirmation, severity, suppression & recovery (`test_alerting_rules_confirmation_and_recovery.py`)
- Phase 8 incident lifecycle, mocked SMTP/Slack/in-app channels, retries, concurrency & FastAPI (`test_incidents_notifications_and_api.py`)
- Phase 9 auth, ownership/IDOR, rate limits, safe errors, and health endpoints (`test_phase9_auth_and_security.py`)
- Phase 10 dashboard JSON, provisioning, and Compose wiring (`test_phase10_grafana.py`)
- Phase 11 production configuration checks and shared SQLAlchemy website/scheduler telemetry (`test_phase11_config.py`, `test_phase11_postgres_pipeline.py`)

## Phase 11 – CI/CD, Deployment and Final Validation

### Supported architecture and deployment profile

The Compose profile runs FastAPI, TimescaleDB, Grafana, and a controlled chaos
target; Toxiproxy is included as an optional internal service. The API uses the
same SQLAlchemy database repository for website registration, scheduled probes,
and historical telemetry, so feature engineering and Grafana query the written
records in PostgreSQL. SQLite remains the default for local unit tests. MLflow
uses the configured tracking URI (SQLite by default); this Compose stack does
not start a separate MLflow server.

The monitoring interval has a 60-second minimum. The API runs one worker because
the APScheduler and rate limiter are process-local. Do not increase API replicas
or worker count without first introducing distributed scheduling and rate-limit
coordination.

### Prerequisites and startup

- Docker Engine with Docker Compose v2.
- Python 3.12 for local development and tests.
- Git.

Prepare local deployment secrets. Generate a separate value for each `replace-*`
entry; the hex output is URL-safe for the Compose-generated database URL:

```powershell
Copy-Item .env.example .env
python -c "import secrets; print(secrets.token_hex(32))"
```

Paste independently generated values into `JWT_SECRET_KEY`, `POSTGRES_PASSWORD`,
`GRAFANA_ADMIN_PASSWORD`, `GRAFANA_DB_PASSWORD`, and `CHAOS_API_TOKEN` in `.env`.
Keep the file private and do not reuse production credentials in CI.

```powershell
docker compose config --quiet
docker compose up -d --build
docker compose ps
docker compose exec api alembic current
```

The API and Grafana are bound to loopback (`127.0.0.1`) by default. Open Swagger
at `http://localhost:8000/docs`, Grafana at `http://localhost:3000`, and use the
admin credentials from `.env`. The database port is also loopback-only for local
administration. Readiness is `GET /api/v1/health/ready`; component status is
`GET /api/v1/health/components`.

For local development without Docker, create and activate a Python 3.12 virtual
environment, install `requirements.txt`, and run `uvicorn api.app:app`. Use
`APP_ENV=development`, SQLite, and local-only credentials. Production validation
is intentionally stricter than this development profile.

### CI and quality gates

`.github/workflows/ci.yml` runs for pushes, pull requests to `main`, and manual
dispatch. It installs the declared dependencies, checks Black and Flake8,
compiles/import-checks application packages, runs the test suite with coverage,
and validates/builds the API and controlled-target images. The coverage gate is
75% across application modules. The current local full-suite run measured
81.32%; the gate is a baseline, not a claim that every module or deployment
path has production-grade coverage.

Run the same local checks:

```powershell
python -m black --check .
python -m flake8
python -m compileall -q api alerting anomaly_detection chaos chaos_target config database evaluation feature_engineering monitoring notifications scheduler services tests
python -m pytest -q --cov=api --cov=alerting --cov=anomaly_detection --cov=chaos --cov=chaos_target --cov=config --cov=database --cov=evaluation --cov=feature_engineering --cov=monitoring --cov=notifications --cov=scheduler --cov=services --cov-report=term-missing:skip-covered --cov-fail-under=75
docker compose config --quiet
docker compose build api chaos-target
```

### API and subsystem map

Versioned routes are under `/api/v1`; legacy `/api/*` routes remain for
compatibility. The main groups are:

| Capability | Representative versioned routes |
|---|---|
| Auth, user and health | `/auth/register`, `/auth/login`, `/users`, `/health/live`, `/health/ready`, `/health/components` |
| Website and telemetry | `/websites`, `/websites/{id}`, `/websites/{id}/check`, `/websites/{id}/metrics`, `/websites/{id}/stats` |
| Features and anomaly detection | `/features/process`, `/features/website/{id}`, `/anomalies/detect`, `/models/isolation-forest/train` |
| Evaluation and experiment tracking | `/evaluation/run`, `/evaluation/runs`, `/mlflow/experiments` |
| Alerting and incidents | `/alert-rules`, `/alerts`, `/incidents`, `/alerting/process`, `/notifications` |
| Controlled chaos | `/chaos/scenarios`, `/chaos/experiments`, `/chaos/events` |

Use `/docs` for the live OpenAPI request and response schemas. Authenticated calls
use `Authorization: Bearer <access-token>`. The first registered account is
promoted to `ADMIN`; protect initial registration and deployment access
appropriately.

### ML and evaluation

Features are derived from telemetry using causal rolling statistics, latency
percentiles, success/failure ratios, DNS/TCP/TLS/HTTP measurements, and EWMA
signals. Ground-truth labels are metadata and are excluded from model feature
columns. Implemented detectors include static thresholds, rolling Z-score,
EWMA, Isolation Forest, STL seasonal residuals, and change-point detection with
`ruptures`; supported ensemble strategies combine detector results.

Isolation Forest preprocessing stores feature-column order and missing-value
medians with each model artifact. Training uses chronological splits and does
not use ground-truth labels as inputs. Scores are detector scores, not calibrated
probabilities. Evaluation includes precision, recall, F1, event matching,
detection delay, false alerts per week, and labeled-data coverage. No universal
accuracy or latency claim is made: actual metrics depend on available labeled
controlled experiments and must be read from saved evaluation runs/MLflow.

### Security and operational limitations

The monitoring path validates URLs, resolved IP addresses, redirects, ports,
timeouts, and response size to reduce SSRF risk. API auth uses Argon2 password
hashing, expiring JWTs, revocation, roles, website ownership checks, request-size
limits, CORS configuration, rate limiting, and safe error envelopes. Grafana
uses a dedicated database role granted read access to application tables.

These controls do not establish that the platform is completely secure.
Review deployment network policies, rotate secrets, configure TLS at a trusted
ingress, test disaster recovery, and audit dependency updates before production.
The built-in rate limiter is process-local, notification providers are optional,
and full TimescaleDB/Grafana/MLflow behavior requires a live deployment to
validate.

### Backup and restore

Create a compressed PostgreSQL dump without exposing the password on the command
line (the database container reads its configured environment). These commands
copy the binary dump through Docker, avoiding PowerShell text-pipeline encoding:

```powershell
docker compose exec -T timescaledb sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc -f /tmp/aiops-backup.dump'
docker cp aiops-timescaledb:/tmp/aiops-backup.dump .\aiops-backup.dump
docker compose exec timescaledb rm -f /tmp/aiops-backup.dump
```

Restore into a separately named, empty database to avoid overwriting existing
data. Create the target database and required extensions/schema as appropriate
for the installed TimescaleDB version, then restore:

```powershell
docker compose exec timescaledb sh -c 'createdb -U "$POSTGRES_USER" aiops_restore'
docker cp .\aiops-backup.dump aiops-timescaledb:/tmp/aiops-restore.dump
docker compose exec -T timescaledb sh -c 'pg_restore -U "$POSTGRES_USER" -d aiops_restore --no-owner /tmp/aiops-restore.dump'
docker compose exec timescaledb rm -f /tmp/aiops-restore.dump
```

Validate the restored database before redirecting application traffic. The
restore command is not intended for a production database without a reviewed
change and tested backup.

### Final project summary

- **Architecture:** versioned FastAPI, service/repository persistence, APScheduler,
  async probing, TimescaleDB, feature engineering, statistical/ML detection,
  evaluation/MLflow, alert/incident processing, and provisioned Grafana.
- **Dashboard set:** overview, availability, latency, SSL/DNS, anomaly detection,
  alerts/incidents, ML evaluation, and chaos engineering.
- **Deployment assets:** Compose configuration, Alembic startup migration,
  non-root application and controlled-target containers, persistent database,
  Grafana, and model volumes.
- **Demonstration:** follow [DEMO_GUIDE.md](DEMO_GUIDE.md); it uses only the
  isolated `chaos-target` service for injected faults.
- **Known limits:** no separate MLflow server or automated production deployment;
  no distributed scheduler/rate limiter; production readiness and live-stack
  performance remain deployment-specific verification tasks.

**Resume description:** Built a Python/FastAPI website monitoring and anomaly
detection platform with SSRF-aware asynchronous probes, PostgreSQL/TimescaleDB
telemetry, causal feature engineering, unsupervised and statistical detectors,
MLflow evaluation, JWT/RBAC-secured APIs, incident workflows, Grafana dashboards,
and Docker/GitHub Actions validation.

---

## 14. License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
