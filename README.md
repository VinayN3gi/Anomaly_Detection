# AIOps – Website Monitoring & Anomaly Detection Platform

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED.svg)](https://www.docker.com/)

An intelligent, production-grade universal website monitoring and anomaly detection platform. Monitors any publicly accessible web service—whether deployed on **Vercel, AWS, Netlify, Render, DigitalOcean, Cloudflare, or custom infrastructure**—capturing fine-grained performance telemetry, tracking uptime, and preparing time-series metrics for machine learning anomaly detection.

---

## 1. Project Overview & Objectives

Traditional ping checks only report binary up/down status without revealing subtle performance degradation, DNS latency spikes, or impending SSL certificate expirations. The **AIOps Website Monitoring Platform** solves this by combining asynchronous active probing, anti-SSRF security boundaries, persistent telemetry collection, and background scheduling.

### Key Capabilities

1. **Universal Hosting Support:** Monitor websites on Vercel, Netlify, AWS, Render, DigitalOcean, VPS, or bare-metal servers.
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
5. **Dual Database Architecture & SQLAlchemy ORM:**
   - SQLAlchemy 2.0 declarative models (`Website`, `MonitoringResult`) with cascading deletes.
   - SQLite for local development and integration tests; PostgreSQL / TimescaleDB ready for production time-series scale.

---

## 2. Architecture

```mermaid
flowchart TD
    User([User / Dashboard Client]) -->|Register / Query| API[FastAPI REST API Layer]
    API -->|Validate Security| Sec[Anti-SSRF Validation Engine]
    API -->|Persist Metadata| DB[(Database Layer - SQLite / TimescaleDB)]
    
    subgraph Engine [Monitoring & Telemetry Engine]
        Sched[Background Scheduler] -->|Trigger Due Checks| Probe[Async Probe Worker]
        Probe -->|DNS Latency| DNS[DNS Resolver]
        Probe -->|TLS Handshake| TLS[SSL Inspector]
        Probe -->|TTFB & Total Latency| HTTP[HTTPX Async Client]
    end
    
    Sched -.->|Query Due Sites| DB
    Probe -->|Store Metrics| DB
    
    subgraph ML [Future AIOps Intelligence Pipeline]
        DB --> MetricsStream[Telemetry Stream]
        MetricsStream --> AD[Anomaly Detection - Isolation Forest / Ruptures]
        AD --> Alerts[Alerting Dispatcher - Slack / Email / Webhook]
    end
```

---

## 3. Technology Stack

- **Runtime & Language:** Python 3.10+ (tested on Python 3.12)
- **Web API Framework:** [FastAPI](https://fastapi.tiangolo.com/) + [Uvicorn](https://www.uvicorn.org/)
- **HTTP Client:** [HTTPX](https://www.python-httpx.org/) (Asynchronous, HTTP/1.1 and HTTP/2)
- **DNS & Cryptography:** `dnspython`, `cryptography`
- **Scheduler:** `APScheduler` (Background periodic execution)
- **Database & ORM:** SQLite3 (dev), `SQLAlchemy` 2.0 async (`asyncpg` / `aiosqlite`), PostgreSQL / TimescaleDB (production)
- **Migrations:** `Alembic` (auto-generate, dialect-aware: SQLite ↔ PostgreSQL / TimescaleDB)
- **Data & Machine Learning:** `pandas`, `numpy`, `scikit-learn`, `statsmodels`, `ruptures`, `mlflow`
- **Containerization:** Docker, Docker Compose
- **Testing:** `pytest`, `pytest-asyncio`

---

## 4. Project Structure

```text
AIOps-Cloud-Infrastructure-Anomaly-Detection/
│
├── api/                               # REST API layer
│   ├── __init__.py
│   ├── chaos_router.py                # Authenticated /api/chaos/* router (Phase 4)
│   └── app.py                         # FastAPI routes, middleware, lifespan
│
├── chaos/                             # Chaos engineering engine & scheduler (Phase 4)
│   ├── __init__.py
│   ├── engine.py                      # ChaosEngine fault execution & recovery
│   ├── scenarios.py                   # 7 predefined reusable chaos scenarios
│   ├── scheduler.py                   # APScheduler fault experiment dispatcher
│   ├── target_client.py               # HTTP + Toxiproxy control client
│   └── toxiproxy.json                 # Isolated Toxiproxy proxy definitions
│
├── chaos_target/                      # Isolated chaos test website microservice (Phase 4)
│   ├── __init__.py
│   ├── app.py                         # Target endpoints (/, /health, /status) & control plane
│   ├── cert_manager.py                # Ephemeral test CA & leaf X.509 cert generator
│   ├── fault_state.py                 # Runtime latency/HTTP 5xx/degradation state controller
│   ├── server.py                      # Multi-listener HTTP (8080), HTTPS (8443), Control (8081)
│   └── Dockerfile                     # Dedicated container image for chaos test target
│
├── monitoring/                        # Core probing and security engines
│   ├── __init__.py
│   ├── timing.py                      # Monotonic clock instrumentation
│   ├── security.py                    # Anti-SSRF, DNS resolution, port validation
│   ├── url_validator.py               # Security validation shim
│   ├── dns_checker.py                 # Async DNS resolver with dnspython
│   ├── ssl_checker.py                 # Async TLS handshake & cert inspection
│   ├── http_checker.py                # HTTPX streaming telemetry probe
│   ├── probe_engine.py                # 4-Phase orchestrator (ProbeResult)
│   └── engine.py                      # Backward-compatibility engine
│
├── database/                          # Persistence layer
│   ├── __init__.py
│   ├── db.py                          # SQLite schema initialization and legacy queries
│   ├── connection.py                  # Async SQLAlchemy engine factory (Phase 3)
│   ├── timescale.py                   # TimescaleDB DDL: hypertables, aggregates, policies (Phase 3)
│   ├── models.py                      # SQLAlchemy 2.0 ORM models (Website, MonitoringResult, Chaos*)
│   ├── chaos_repository.py            # Async ChaosRepository & ground-truth queries (Phase 4)
│   └── repository.py                  # Sync MonitoringRepository + Async AsyncMonitoringRepository
│
├── services/                          # Domain business logic
│   ├── __init__.py
│   └── website_service.py             # Website registration, probe orchestration
│
├── scheduler/                         # Background job runner
│   ├── __init__.py
│   └── monitor_scheduler.py           # APScheduler periodic runner with concurrency & overlap guard
│
├── models/                            # Data contracts and schemas
│   ├── __init__.py
│   ├── chaos_schemas.py               # Pydantic v2 schemas for chaos & ground-truth APIs
│   └── schemas.py                     # Pydantic v2 request/response schemas
│
├── config/                            # Structured configuration & logging
│   ├── __init__.py
│   ├── settings.py                    # Environment settings
│   └── logging_config.py              # Structured JSON / console logger
│
├── anomaly_detection/                 # Machine learning anomaly detection (Phase 3)
│   └── __init__.py
│
├── alerting/                          # Alerting and webhook dispatchers (Phase 4)
│   └── __init__.py
│
├── tests/                             # Automated test suite (193 tests)
│   ├── __init__.py
│   ├── test_setup.py                  # Environment and directory structure tests
│   ├── test_security.py               # Anti-SSRF boundary tests
│   ├── test_url_validator.py          # Strict URL validation and SSRF tests
│   ├── test_dns_checker.py            # DNS checker tests
│   ├── test_ssl_checker.py            # SSL inspection and cert parsing tests
│   ├── test_http_checker.py           # HTTP checker and streaming telemetry tests
│   ├── test_probe_engine.py           # 4-phase probe engine pipeline tests
│   ├── test_monitoring_repository.py  # SQLAlchemy repository and FK cascade tests
│   ├── test_monitoring_engine.py      # HTTP/DNS/SSL probe unit tests
│   ├── test_database.py               # SQLite persistence and query tests
│   ├── test_api.py                    # FastAPI endpoint integration tests
│   ├── test_scheduler.py              # APScheduler interval, concurrency, and lifecycle tests
│   ├── test_async_repository.py       # Async repository methods (Phase 3)
│   ├── test_timescaledb.py            # TimescaleDB connection and DDL tests (Phase 3)
│   ├── test_chaos_target.py           # Controlled chaos test service & fault modes (Phase 4)
│   ├── test_chaos_engine_and_labels.py # ChaosEngine, scheduler, recovery & labels (Phase 4)
│   └── test_chaos_api.py              # Chaos API authorization, validation & lifecycle (Phase 4)
│
├── data/                              # Local database and persistent storage
├── alembic/                           # Database migration scripts (Phase 3)
│   ├── env.py                         # Async-aware migration environment
│   └── versions/                      # Migration revision files
├── config.py                          # Centralized environment configuration
├── main.py                            # CLI entry-point and server launcher
├── requirements.txt                   # Locked project dependencies
├── Dockerfile                         # Container definition
├── docker-compose.yml                 # Multi-container stack (API, TimescaleDB, Grafana)
├── .dockerignore                      # Docker build exclusions
├── .env.example                       # Environment configuration template
├── pytest.ini                         # Pytest configuration
└── README.md                          # Documentation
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

Docker Compose requires strong environment values for `JWT_SECRET_KEY`, `POSTGRES_PASSWORD`, and `GRAFANA_ADMIN_PASSWORD`. The API container runs `alembic upgrade head` before starting Uvicorn.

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

Register controlled target and launch a latency experiment:
```bash
# 1. Register the controlled internal test service
curl -X POST "http://127.0.0.1:8000/api/v1/websites" \
     -H "Content-Type: application/json" \
     -d '{"url": "http://chaos-target:8080", "name": "Chaos Target", "check_interval": 60}'

# 2. Create a latency spike experiment (authenticated)
curl -X POST "http://127.0.0.1:8000/api/chaos/experiments" \
     -H "Content-Type: application/json" \
     -H "X-Chaos-Token: aiops-chaos-dev-token" \
     -d '{"website_id": 1, "scenario_name": "latency_spike", "scenario_overrides": {"latency_ms": 2000, "duration_seconds": 180}}'

# 3. Start experiment 1
curl -X POST "http://127.0.0.1:8000/api/chaos/experiments/1/start" \
     -H "X-Chaos-Token: aiops-chaos-dev-token"

# 4. Retrieve labeled monitoring telemetry
curl -H "X-Chaos-Token: aiops-chaos-dev-token" \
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
     -H "X-Chaos-Token: aiops-chaos-dev-token" \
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
     -H "X-Chaos-Token: aiops-chaos-dev-token" \
     -d '{"window_duration": 60, "train_ratio": 0.8}'

# 2. Run anomaly detection for website 1
curl -X POST "http://127.0.0.1:8000/api/anomalies/detect" \
     -H "Content-Type: application/json" \
     -H "X-Chaos-Token: aiops-chaos-dev-token" \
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

Phase 7 defaults to a local SQLite tracking store (`MLFLOW_TRACKING_URI=sqlite:///data/mlflow.db`) and supports a standalone MLflow server (`mlflow 3.18.0`):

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
     -H "X-Chaos-Token: aiops-chaos-dev-token" \
     -d '{"website_id": 1, "window_duration": 60, "mode": "persisted"}'

# Compare all detectors and export CSV/JSON reports
curl "http://127.0.0.1:8000/api/evaluation/comparison"
curl "http://127.0.0.1:8000/api/evaluation/export?format=csv&report_type=comparison" -o comparison.csv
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
     -H "X-Chaos-Token: aiops-chaos-dev-token" \
     -d '{"website_id": 1, "window_duration": 60}'

# Test in-app / email / slack notification channel
curl -X POST "http://127.0.0.1:8000/api/notifications/test" \
     -H "Content-Type: application/json" \
     -H "X-Chaos-Token: aiops-chaos-dev-token" \
     -d '{"channel": "in_app"}'
```

---

## 13. Running the Test Suite

Execute the test suite with coverage and verbose reporting:

```bash
pytest -v
```

The test suite validates (309 tests total — Phase 1: 88, Phase 2: 65, Phase 3: 19, Phase 4: 21, Phase 5: 76, Phase 6: 22, Phase 7: 10, Phase 8: 8):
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

---

## 14. License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
