"""Phase 10 Grafana provisioning and dashboard validation."""

from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
GRAFANA_ROOT = ROOT / "monitoring" / "grafana"


def test_grafana_provisioning_files_exist() -> None:
    assert (GRAFANA_ROOT / "provisioning" / "datasources" / "datasource.yml").is_file()
    assert (GRAFANA_ROOT / "provisioning" / "dashboards" / "dashboard.yml").is_file()
    assert (
        GRAFANA_ROOT / "postgres-init" / "001-grafana-readonly.sh"
    ).is_file()


def test_postgres_init_script_uses_unix_line_endings() -> None:
    init_script = GRAFANA_ROOT / "postgres-init" / "001-grafana-readonly.sh"
    assert b"\r" not in init_script.read_bytes()


def test_all_phase10_dashboards_are_valid_json() -> None:
    dashboard_dir = GRAFANA_ROOT / "dashboards"
    expected = {
        "overview.json",
        "availability.json",
        "latency.json",
        "ssl-dns.json",
        "anomaly-detection.json",
        "incidents-alerts.json",
        "ml-evaluation.json",
        "chaos-engineering.json",
    }
    assert expected.issubset({path.name for path in dashboard_dir.glob("*.json")})

    for dashboard_path in dashboard_dir.glob("*.json"):
        dashboard = json.loads(dashboard_path.read_text(encoding="utf-8"))
        assert dashboard["uid"]
        assert dashboard["title"]
        assert dashboard["panels"]
        for panel in dashboard["panels"]:
            assert panel["title"]


def test_dashboard_queries_use_timescaledb_uid() -> None:
    for dashboard_path in (GRAFANA_ROOT / "dashboards").glob("*.json"):
        content = dashboard_path.read_text(encoding="utf-8")
        assert "TimescaleDB" in content


def test_datasource_does_not_contain_hardcoded_credentials() -> None:
    datasource = (
        GRAFANA_ROOT
        / "provisioning"
        / "datasources"
        / "datasource.yml"
    ).read_text(encoding="utf-8")
    assert "${GRAFANA_DB_USER}" in datasource
    assert "${GRAFANA_DB_PASSWORD}" in datasource
    assert "grafana_readonly" not in datasource
    assert "password:" in datasource


def test_compose_uses_pinned_grafana_and_provisions_dashboards() -> None:
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "grafana/grafana:11.4.0" in compose
    assert "./monitoring/grafana/provisioning:/etc/grafana/provisioning:ro" in compose
    assert "./monitoring/grafana/dashboards:/var/lib/grafana/dashboards:ro" in compose
    assert "001-grafana-readonly.sh" in compose
