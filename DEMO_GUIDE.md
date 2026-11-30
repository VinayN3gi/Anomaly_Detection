# Controlled End-to-End Demonstration

This walkthrough exercises the local Compose stack using only the isolated
`chaos-target` service. It does not send probes or faults to public websites.
Run the commands from the repository root in PowerShell. Docker Engine and
Docker Compose v2 must be available.

## 1. Start and verify the stack

Complete the secret setup in the README's Phase 11 section, then start services:

```powershell
docker compose config --quiet
docker compose up -d --build
docker compose ps
Invoke-RestMethod http://127.0.0.1:8000/api/v1/health/ready
Invoke-RestMethod http://127.0.0.1:8000/api/v1/health/components
```

Wait for the API, TimescaleDB, and chaos target health checks to pass before
continuing. The API container applies Alembic migrations during startup. Review
its logs if readiness does not succeed:

```powershell
docker compose logs --tail 100 api
```

## 2. Register and authenticate

The first user registered in an empty database becomes `ADMIN`. Provide a
unique username and a strong local demo password; do not put production
credentials in shell history or this guide.

```powershell
$base = 'http://127.0.0.1:8000'
$demoPassword = & .\venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(24))"
$registration = @{
    username = 'demo-admin'
    email = 'demo-admin@example.test'
    password = $demoPassword
} | ConvertTo-Json

Invoke-RestMethod -Method Post -Uri "$base/api/v1/auth/register" `
    -ContentType 'application/json' -Body $registration

$login = @{
    username = 'demo-admin'
    password = $demoPassword
} | ConvertTo-Json
$tokens = Invoke-RestMethod -Method Post -Uri "$base/api/v1/auth/login" `
    -ContentType 'application/json' -Body $login
$headers = @{ Authorization = "Bearer $($tokens.access_token)" }
```

If the database already contains users, registration creates a `USER`; sign in
with an existing administrator account instead. Check the logged-in identity:

```powershell
Invoke-RestMethod -Uri "$base/api/v1/auth/me" -Headers $headers
```

## 3. Register the controlled target

The URL host below is on the application's chaos allowlist and resolves only
inside the Compose network. Registration also performs an initial health probe.

```powershell
$siteBody = @{
    url = 'http://chaos-target:8080'
    name = 'Local Chaos Target'
    check_interval = 60
} | ConvertTo-Json
$site = Invoke-RestMethod -Method Post -Uri "$base/api/v1/websites" `
    -Headers $headers -ContentType 'application/json' -Body $siteBody
$websiteId = $site.id
Invoke-RestMethod -Uri "$base/api/v1/websites/$websiteId" -Headers $headers
```

Keep the returned website ID for subsequent calls. Baseline history improves
the feature and anomaly demonstration. The scheduler probes at intervals no
shorter than 60 seconds; wait at least two minutes after registration before
running the fault if you want multiple normal observations.

## 4. Inject a bounded fault and inspect telemetry

This starts the predefined 120-second HTTP 503 scenario against the controlled
target. The application rejects chaos experiments aimed at non-allowlisted
hosts. Do not change the target URL to a public or third-party host.

```powershell
$experimentBody = @{
    website_id = $websiteId
    scenario_name = 'http_error_burst'
    scenario_overrides = @{
        duration_seconds = 120
        http_status = 503
        error_rate = 1.0
    }
    auto_start = $true
} | ConvertTo-Json -Depth 5
$experiment = Invoke-RestMethod -Method Post `
    -Uri "$base/api/v1/chaos/experiments" `
    -Headers $headers -ContentType 'application/json' -Body $experimentBody
$experimentId = $experiment.id

Start-Sleep -Seconds 130
Invoke-RestMethod -Uri "$base/api/v1/chaos/experiments/$experimentId" `
    -Headers $headers
Invoke-RestMethod -Uri "$base/api/v1/websites/$websiteId/metrics?limit=20" `
    -Headers $headers
```

The fault is recorded as ground truth by the chaos subsystem; monitoring
records are produced by actual probes. Probe timing is independent of the
experiment duration, so a short experiment may contain only one or two
observations. Trigger one recovered-state probe and inspect the labeled data:

```powershell
Invoke-RestMethod -Method Post `
    -Uri "$base/api/v1/websites/$websiteId/check" -Headers $headers
Invoke-RestMethod `
    -Uri "$base/api/v1/chaos/labels/website/$websiteId/dataset" `
    -Headers $headers
```

## 5. Process features, anomalies, and alerts

Feature processing uses the stored monitoring history. The 60-second feature
window makes this quick to demonstrate; results depend on how many probe
timestamps have been collected.

```powershell
$featureBody = @{
    website_id = $websiteId
    window_durations = @(60)
} | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri "$base/api/v1/features/process" `
    -Headers $headers -ContentType 'application/json' -Body $featureBody
Invoke-RestMethod `
    -Uri "$base/api/v1/features/website/$websiteId?window_duration=60&limit=20" `
    -Headers $headers
```

Run the existing statistical and ML detector pipeline over the resulting
feature windows:

```powershell
$detectBody = @{
    website_id = $websiteId
    window_duration = 60
} | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri "$base/api/v1/anomalies/detect" `
    -Headers $headers -ContentType 'application/json' -Body $detectBody
Invoke-RestMethod `
    -Uri "$base/api/v1/anomalies/website/$websiteId?limit=20" `
    -Headers $headers
```

An anomaly is not guaranteed: detectors need enough usable history, and a
single short fault may not cross configured thresholds or ensemble agreement.
The evaluation path likewise needs persisted predictions, labels, and enough
feature windows; it may report insufficient data for a minimal demo. To inspect
evaluation after collecting a longer controlled history:

```powershell
$evaluationBody = @{
    website_id = $websiteId
    window_duration = 60
    mode = 'chronological'
    log_to_mlflow = $true
} | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri "$base/api/v1/evaluation/run" `
    -Headers $headers -ContentType 'application/json' -Body $evaluationBody
Invoke-RestMethod -Uri "$base/api/v1/evaluation/runs?limit=20" `
    -Headers $headers
```

Process detections into the existing alert rules, then inspect alerts and
incidents. These are separate steps; no alert or incident is promised unless a
detection meets an enabled rule and confirmation policy.

```powershell
$alertBody = @{
    website_id = $websiteId
    window_duration = 60
} | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri "$base/api/v1/alerting/process" `
    -Headers $headers -ContentType 'application/json' -Body $alertBody
Invoke-RestMethod -Uri "$base/api/v1/alerts/website/$websiteId" `
    -Headers $headers
Invoke-RestMethod -Uri "$base/api/v1/incidents?website_id=$websiteId" `
    -Headers $headers
Invoke-RestMethod -Uri "$base/api/v1/notifications?limit=20" `
    -Headers $headers
```

## 6. Grafana and cleanup

Open Grafana at `http://127.0.0.1:3000` and sign in with `GRAFANA_ADMIN_USER`
and `GRAFANA_ADMIN_PASSWORD` from the local `.env`. The provisioned dashboards
query PostgreSQL and will show data only after telemetry, features, anomaly
records, or incidents have been stored.

Stop and remove the demo stack when finished:

```powershell
docker compose down
```

This preserves named volumes and demo data. To also remove the stack's
persistent database, Grafana, model, and chaos-certificate volumes, use
`docker compose down --volumes` only when intentionally discarding that data.
