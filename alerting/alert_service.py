"""End-to-End Alert Processing & Recovery Orchestration Pipeline (Phase 8)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import logging
import time
from typing import Any

from alerting.alert_repository import AlertRepository
from alerting.config import AlertingConfig
from alerting.confirmation import ConfirmationEngine
from alerting.deduplication import DeduplicationManager
from alerting.incident_service import IncidentService
from alerting.recovery import RecoveryDetector
from alerting.rule_engine import AlertRuleEngine
from alerting.severity import classify_alert_severity, summarize_severity_inputs
from anomaly_detection.utils import ensure_utc
from notifications.base import NotificationPayload
from notifications.notification_service import NotificationService
from notifications.templates import (
    format_incident_body,
    format_incident_subject,
)

logger = logging.getLogger("aiops.alerting.pipeline")


class AlertProcessingPipeline:
    """Consumes Phase 6 detections, confirms alerts, manages incidents & recovery."""

    def __init__(
        self,
        repository: AlertRepository | None = None,
        notification_service: NotificationService | None = None,
        config: AlertingConfig | None = None,
    ) -> None:
        self.config = config or AlertingConfig()
        self.config.validate()
        self.repository = repository or AlertRepository()
        self.notification_service = notification_service or NotificationService(
            repository=self.repository
        )
        self.rule_engine = AlertRuleEngine()
        self.confirmation_engine = ConfirmationEngine(self.config)
        self.deduplication = DeduplicationManager(self.config)
        self.incident_service = IncidentService(
            repository=self.repository, config=self.config
        )
        self.recovery_detector = RecoveryDetector(self.config)
        self._website_locks: dict[int, asyncio.Lock] = {}

    def _lock_for_website(self, website_id: int) -> asyncio.Lock:
        if website_id not in self._website_locks:
            self._website_locks[website_id] = asyncio.Lock()
        return self._website_locks[website_id]

    async def process_detections(
        self,
        website_id: int | None = None,
        window_duration: int = 60,
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        """Evaluate Phase 6 detections through rules, confirmation, incidents, and recovery."""
        t0 = time.perf_counter()
        ref_now = ensure_utc(now_utc or datetime.now(timezone.utc))

        if website_id is not None:
            await self.repository.get_website_or_raise(website_id)

        db_rules = await self.repository.ensure_default_rules()
        rule_dicts = [r.to_dict() for r in db_rules]

        detections = await self.repository.list_recent_detections(
            website_id=website_id, window_duration=window_duration, limit=1000
        )
        det_dicts = [d.to_dict() for d in detections]

        # Group detections by (website_id, window_start) for detector agreement
        by_site_window: dict[tuple[int, str], list[dict[str, Any]]] = {}
        for d in det_dicts:
            key = (int(d["website_id"]), str(d["window_start"]))
            by_site_window.setdefault(key, []).append(d)

        alerts_created = 0
        alerts_suppressed = 0
        incidents_created = 0
        incidents_updated = 0
        notifications_dispatched = 0

        for det in det_dicts:
            if not det.get("is_anomaly"):
                continue

            site_id = int(det["website_id"])
            async with self._lock_for_website(site_id):
                feat_row = await self.repository.get_feature_for_window(
                    website_id=site_id,
                    window_start=ensure_utc(det["window_start"]),
                    window_duration=window_duration,
                )
                feat_ctx = feat_row.to_dict() if feat_row is not None else {}

                matches = self.rule_engine.evaluate(
                    det, feature_context=feat_ctx, rules=rule_dicts
                )
                if not matches:
                    continue

                same_win = by_site_window.get(
                    (site_id, str(det["window_start"])), [det]
                )
                for match in matches:
                    # Idempotency: never re-evaluate same detection + rule
                    if await self.repository.alert_exists(
                        site_id, det.get("id"), match.rule_id
                    ):
                        continue

                    conf = self.confirmation_engine.evaluate(
                        current_detection=det,
                        recent_completed_detections=det_dicts,
                        same_window_detections=same_win,
                        severity=match.severity,
                        mode_override=match.confirmation_override.get(
                            "confirmation_mode"
                        ),
                        n_override=match.confirmation_override.get("confirmation_n"),
                        m_override=match.confirmation_override.get("confirmation_m"),
                        now_utc=ref_now,
                    )
                    if not conf.confirmed:
                        continue

                    final_sev = classify_alert_severity(
                        base_severity=match.severity,
                        phase6_severity=det.get("severity"),
                        anomaly_score=det.get("anomaly_score"),
                        failure_rate=feat_ctx.get("failure_rate"),
                        http_error_rate=feat_ctx.get("http_error_rate"),
                        ssl_expiry_days=feat_ctx.get("min_ssl_expiry_days"),
                        agreeing_detectors=conf.agreeing_detectors,
                        consecutive_failed_probes=int(
                            feat_ctx.get("consecutive_failed_probes") or 0
                        ),
                    )

                    # Check active incident for duplicate suppression BEFORE updating it
                    existing_active = await self.repository.find_grouping_incident(
                        website_id=site_id,
                        alert_category=match.rule_type,
                    )
                    sup = self.deduplication.evaluate_suppression(
                        active_incident=(
                            existing_active.to_dict() if existing_active else None
                        ),
                        new_severity=final_sev,
                        now_utc=ref_now,
                    )

                    affected_metrics = list(det.get("detected_metrics") or [])
                    if not affected_metrics and match.metric_details:
                        affected_metrics = [
                            k
                            for k in match.metric_details.keys()
                            if k not in ("threshold", "detected_via")
                        ]

                    incident, action = (
                        await self.incident_service.open_or_update_incident(
                            website_id=site_id,
                            alert_category=match.rule_type,
                            title=match.title,
                            description=match.description,
                            severity=final_sev,
                            detection_method=str(det["detection_method"]),
                            affected_metrics=affected_metrics,
                            detected_at=ensure_utc(det["window_end"]),
                        )
                    )
                    if action == "CREATED":
                        incidents_created += 1
                    else:
                        incidents_updated += 1

                    alert_row = await self.repository.create_alert(
                        {
                            "website_id": site_id,
                            "incident_id": incident.id,
                            "anomaly_detection_id": det.get("id"),
                            "rule_id": match.rule_id,
                            "window_start": det["window_start"],
                            "title": match.title,
                            "description": match.description,
                            "severity": final_sev,
                            "status": (
                                "SUPPRESSED"
                                if sup.suppress_notification
                                else "CONFIRMED"
                            ),
                            "detection_method": det["detection_method"],
                            "metric_details": {
                                **match.metric_details,
                                **summarize_severity_inputs(feat_ctx),
                            },
                            "contributing_observations": conf.contributing_observations,
                            "is_suppressed": sup.suppress_notification,
                        }
                    )
                    if alert_row is None:
                        continue
                    alerts_created += 1
                    if sup.suppress_notification:
                        alerts_suppressed += 1
                        continue

                    # Notification dispatch is isolated: failures must NOT roll back alert/incident
                    event_kind = (
                        "ESCALATED"
                        if action == "ESCALATED"
                        else (
                            "INCIDENT_OPENED"
                            if action in ("CREATED", "REOPENED")
                            else "INCIDENT_OPENED"
                        )
                    )
                    try:
                        inc_dict = incident.to_dict()
                        payload = NotificationPayload(
                            channel="all",
                            recipient="",
                            subject=format_incident_subject(
                                event_kind, final_sev, incident.title
                            ),
                            message=format_incident_body(
                                event_kind,
                                inc_dict,
                                extra_note=sup.reason,
                            ),
                            severity=final_sev,
                            event_kind=event_kind,
                            incident_id=incident.id,
                            incident_uid=incident.incident_id,
                            alert_id=alert_row.id,
                            website_id=site_id,
                            dedup_key=self.deduplication.build_notification_dedup_key(
                                incident.id,
                                "all",
                                event_kind,
                                bucket=str(incident.occurrence_count),
                            ),
                        )
                        sent_list = await self.notification_service.dispatch_for_event(
                            payload, is_recovery=False
                        )
                        if sent_list:
                            await self.incident_service.mark_notified(incident.id)
                            notifications_dispatched += len(sent_list)
                    except Exception as exc:
                        logger.error(
                            "Notification dispatch failed for incident %s: %s",
                            incident.incident_id,
                            exc,
                        )

        # Evaluate active incidents for automatic recovery
        rec_summary = await self.check_all_recoveries(
            website_id=website_id, now_utc=ref_now
        )

        return {
            "status": "COMPLETED",
            "detections_scanned": len(det_dicts),
            "alerts_created": alerts_created,
            "alerts_suppressed": alerts_suppressed,
            "incidents_created": incidents_created,
            "incidents_updated": incidents_updated,
            "incidents_resolved": rec_summary["resolved_count"],
            "notifications_dispatched": notifications_dispatched
            + rec_summary["recovery_notifications"],
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    async def check_all_recoveries(
        self,
        website_id: int | None = None,
        now_utc: datetime | None = None,
    ) -> dict[str, int]:
        """Monitor active incidents for recovery and send recovery notifications."""
        ref_now = ensure_utc(now_utc or datetime.now(timezone.utc))
        active_incidents = await self.repository.list_incidents(
            website_id=website_id, active_only=True, limit=200
        )
        resolved_count = 0
        recovery_notifications = 0

        for inc in active_incidents:
            probes = [
                p.to_dict()
                for p in await self.repository.list_recent_probes(
                    inc.website_id, limit=20
                )
            ]
            recent_dets = [
                d.to_dict()
                for d in await self.repository.list_recent_detections(
                    website_id=inc.website_id, limit=20
                )
            ]
            rec = self.recovery_detector.check_recovery(
                incident=inc.to_dict(),
                recent_probes=probes,
                latest_anomalous_detections=recent_dets,
                now_utc=ref_now,
            )
            if not rec.recovered:
                continue

            await self.repository.add_incident_event(
                inc.id,
                event_type="RECOVERY_DETECTED",
                description=rec.reason,
                metadata={"healthy_streak": rec.healthy_probe_streak},
            )
            resolved_inc = await self.incident_service.resolve_incident(
                inc.id, note=rec.reason, automatic=True
            )
            resolved_count += 1

            try:
                inc_dict = resolved_inc.to_dict()
                payload = NotificationPayload(
                    channel="all",
                    recipient="",
                    subject=format_incident_subject(
                        "RECOVERED", resolved_inc.severity, resolved_inc.title
                    ),
                    message=format_incident_body(
                        "RECOVERED", inc_dict, extra_note=rec.reason
                    ),
                    severity=resolved_inc.severity,
                    event_kind="RECOVERED",
                    incident_id=resolved_inc.id,
                    incident_uid=resolved_inc.incident_id,
                    website_id=resolved_inc.website_id,
                    dedup_key=self.deduplication.build_notification_dedup_key(
                        resolved_inc.id,
                        "all",
                        "RECOVERED",
                        bucket=str(resolved_inc.occurrence_count),
                    ),
                )
                sent_list = await self.notification_service.dispatch_for_event(
                    payload, is_recovery=True
                )
                recovery_notifications += len(sent_list)
            except Exception as exc:
                logger.error(
                    "Recovery notification failed for incident %s: %s",
                    resolved_inc.incident_id,
                    exc,
                )

        return {
            "resolved_count": resolved_count,
            "recovery_notifications": recovery_notifications,
        }
