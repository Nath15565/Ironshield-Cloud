"""Project attributed combined-check evidence into the existing Review workspace."""
from copy import deepcopy
from pathlib import Path

from .evidence import CollectionRun, EvidenceItem, evidence_from_scan_finding, normalize_subject, stable_id
from .joint_check import _validate_report, result_text
from .models import ScanFinding, utc_now_iso


def ingest_joint_check(workspace, result):
    _validate_report(result)
    revision = result.get("revision", 0)
    run_id = stable_id("joint-check", result["id"], revision)
    if run_id in workspace.runs or any(r.metadata.get("check_id") == result["id"] and
                                      r.metadata.get("revision", 0) > revision for r in workspace.runs.values()):
        return  # Reopening or replaying a revision must not undo a review decision.
    observed = result.get("refreshed_at") or result["finished_at"]
    workspace.add_run(CollectionRun(
        id=run_id, kind="joint_check", roots=[result["path"]], started_at=result["started_at"],
        finished_at=observed, status="Completed" if result.get("refresh_status", "completed") == "completed" else "Limited",
        summary={"summary": result["summary"], "defender_status": result["defender"]["status"]},
        metadata={"check_id": result["id"], "revision": revision, "health_freshness_eligible": False},
    ))
    metadata = {"check_id": result["id"], "revision": revision, "evidence_refreshed_at": observed}
    report = workspace.add_evidence(EvidenceItem(
        id=stable_id(run_id, "report"), type="CombinedCheck", source_run_id=run_id,
        title=result["summary"], subject=result["path"], normalized_subject=normalize_subject(result["path"]),
        observed_at=result["finished_at"], metadata=metadata, detail=result_text(result), raw_reference=deepcopy(result),
    ), save=False)

    def ingest_static(finding):
        if finding.is_suspicious:
            evidence = evidence_from_scan_finding(finding, run_id)
            evidence.metadata.update(metadata)
            evidence.observed_at = result["finished_at"]  # Refresh is not another static scan.
            workspace.add_evidence(evidence, save=False)
            workspace.upsert_triage(
                kind="File", stable_key=f"file:{finding.sha256 or finding.display_path}",
                title=Path(finding.display_path).name, subject=finding.display_path,
                risk_score=finding.risk_score, risk_level=finding.risk_level,
                reason_summary="IronShield indicators need review: " + finding.reason_summary,
                sha256=finding.sha256, source="IronShield",
                status="Allowed" if workspace.is_allowed_finding(finding) else "New",
                evidence_ids=[evidence.id, report.id],
            )
        for child in finding.children:
            ingest_static(child)

    if result.get("ironshield"):
        ingest_static(ScanFinding.from_dict(result["ironshield"]))
    for detection in result["defender"].get("fresh_records", []):
        identity = detection.get("DetectionID")
        if not identity:
            continue
        acted = (detection.get("ActionSuccess") is True and detection.get("ThreatStatusID") in {2, 3, 4, 6}
                 and detection.get("AdditionalActionsBitMask") == 0)
        label = "Defender took action" if acted else "Defender reported a threat"
        stale = result.get("refresh_status") == "unavailable" or identity in result["defender"].get("records_missing_on_refresh", [])
        reason = label + (" (last known evidence; current state unverified)" if stale else "") + ". Review the detection and any remaining actions in Windows Security."
        evidence = workspace.add_evidence(EvidenceItem(
            id=stable_id(run_id, "defender", identity), type="DefenderDetection", source_run_id=run_id,
            title=label, subject=result["path"], normalized_subject=normalize_subject(result["path"]),
            risk_level="Medium" if acted else "High", reason_summary=reason,
            observed_at=detection.get("LastThreatStatusChangeTime") or result["finished_at"],
            metadata=dict(metadata, provider="Microsoft Defender", detection_id=identity), raw_reference=deepcopy(detection),
        ), save=False)
        # Defender IDs remain stable across checks and refreshes; scanner scores stay separate.
        existing = next((r for r in workspace.triage.values() if r.kind == "Defender" and any(
            workspace.evidence.get(eid) and workspace.evidence[eid].metadata.get("detection_id") == identity
            for eid in r.evidence_ids)), None)
        prior = next((workspace.evidence[eid].raw_reference for eid in reversed(existing.evidence_ids)
                      if eid in workspace.evidence and workspace.evidence[eid].type == "DefenderDetection"), None) if existing else None
        record = workspace.upsert_triage(
            kind="Defender", stable_key="defender:" + identity, title=Path(result["path"]).name,
            subject=result["path"], risk_score=0, risk_level=evidence.risk_level, reason_summary=reason,
            source="Microsoft Defender", status="New", evidence_ids=[evidence.id, report.id],
        )
        changed = prior and any(prior.get(k) != detection.get(k) for k in ("ThreatStatusID", "ActionSuccess", "AdditionalActionsBitMask"))
        if changed and not acted and not stale and record.status in {"Benign", "Allowed", "Ignored", "Quarantined", "Resolved"}:
            record.status_history.append({"timestamp": utc_now_iso(), "old": record.status, "new": "Needs Follow-up"})
            record.status = "Needs Follow-up"
    workspace.refresh_correlations(save=False)
    workspace.save()
