from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from .db import AssetSnapshot, Task
from .risk_groups import build_risk_groups, risk_type_summary, severity_summary


def asset_key(target: str) -> str:
    normalized = target.strip().rstrip("/").lower()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def load_memory_context(db: Session, target: str) -> dict[str, Any]:
    key = asset_key(target)
    rows = (
        db.query(AssetSnapshot)
        .filter(AssetSnapshot.asset_key == key)
        .order_by(AssetSnapshot.created_at.desc())
        .limit(10)
        .all()
    )
    latest = rows[0] if rows else None
    task_rows = (
        db.query(Task)
        .filter(
            Task.target == target,
            Task.status.in_(("completed", "partial", "failed", "cancelled")),
        )
        .order_by(Task.created_at.desc())
        .limit(8)
        .all()
    )
    recent_runs: list[dict[str, Any]] = []
    tool_stats: dict[str, dict[str, int]] = {}
    learned_lessons: list[str] = []
    for task in task_rows:
        report = task.report_json or {}
        trace = list(report.get("execution_trace") or [])
        decisions = list(report.get("scan_decisions") or [])
        completed = sorted(
            {
                str(item.get("node_name"))
                for item in trace
                if str(item.get("status")) in {"done", "completed"}
                and item.get("node_name")
            }
        )
        failed = sorted(
            {
                str(item.get("node_name"))
                for item in trace
                if str(item.get("status")) == "failed" and item.get("node_name")
            }
        )
        for node in completed:
            entry = tool_stats.setdefault(node, {"success": 0, "failed": 0})
            entry["success"] += 1
        for node in failed:
            entry = tool_stats.setdefault(node, {"success": 0, "failed": 0})
            entry["failed"] += 1
        recent_runs.append(
            {
                "task_id": task.id,
                "status": task.status,
                "created_at": task.created_at.isoformat() if task.created_at else "",
                "routing_strategy": task.routing_strategy or "hybrid_react",
                "tool_profile": task.tool_profile,
                "completed_tools": completed[:12],
                "failed_tools": failed[:12],
                "decision_count": len(decisions),
                "finding_count": len(task.findings or []),
            }
        )
        for lesson in (task.memory_context or {}).get("lessons", [])[-4:]:
            text = str(lesson or "").strip()
            if text and text not in learned_lessons:
                learned_lessons.append(text)
    for node, counts in sorted(tool_stats.items()):
        if counts["success"] >= 2 and counts["failed"] == 0:
            learned_lessons.append(f"{node} 在该资产上连续成功，可优先保留。")
        elif counts["failed"] >= 2 and counts["success"] == 0:
            learned_lessons.append(f"{node} 在该资产上连续失败，下次应降低优先级并检查前置条件。")
    previous = None
    if latest is not None:
        previous = {
            "task_id": latest.task_id,
            "scan_at": latest.created_at.isoformat(),
            "finding_count": latest.finding_count,
            "risk_group_count": latest.risk_group_count,
            "risk_types": latest.risk_types or [],
            "severity_counts": latest.severity_counts or {},
        }
        for risk in (latest.risk_types or [])[:6]:
            learned_lessons.append(f"{risk} 是最近一次仍存在的风险，应优先复核。")
    learned_lessons = list(dict.fromkeys(learned_lessons))[:8]
    return {
        "asset_key": key,
        "scan_count": len(rows),
        "previous": previous,
        "new_risk_types": [],
        "persistent_risk_types": latest.risk_types if latest else [],
        "resolved_risk_types": [],
        "recent_runs": recent_runs[:5],
        "tool_stats": tool_stats,
        "lessons": learned_lessons,
        "context_digest": {
            "scan_count": len(rows),
            "recent_strategies": [
                item["routing_strategy"] for item in recent_runs[:3]
            ],
            "lessons": learned_lessons,
        },
    }


def complete_memory_context(
    context: dict[str, Any],
    findings: list[dict[str, Any]],
    groups: list[dict[str, Any]],
    execution_trace: list[dict[str, Any]] | None = None,
    scan_decisions: list[dict[str, Any]] | None = None,
    routing_strategy: str = "hybrid_react",
) -> dict[str, Any]:
    previous = context.get("previous") or {}
    previous_types = set(previous.get("risk_types") or [])
    current_types = set(risk_type_summary(groups))
    lessons = list(context.get("lessons") or [])
    current_nodes = {
        "success": sorted(
            {
                str(item.get("node_name"))
                for item in (execution_trace or [])
                if str(item.get("status")) in {"done", "completed"}
                and item.get("node_name")
            }
        ),
        "failed": sorted(
            {
                str(item.get("node_name"))
                for item in (execution_trace or [])
                if str(item.get("status")) == "failed" and item.get("node_name")
            }
        ),
    }
    for node in current_nodes["failed"][:4]:
        lessons.append(f"本次 {node} 执行失败，下次应先检查条件或前置结果。")
    for node in current_nodes["success"][:4]:
        lessons.append(f"本次 {node} 成功执行，可作为后续同类资产的候选路径。")
    for risk in sorted(current_types - previous_types)[:4]:
        lessons.append(f"新增风险 {risk}，下次应提高对应验证工具的优先级。")
    for risk in sorted(previous_types - current_types)[:4]:
        lessons.append(f"风险 {risk} 本次未再出现，可降低重复验证优先级。")
    lessons = list(dict.fromkeys(item for item in lessons if item))[:8]
    result = {
        **context,
        "current_finding_count": len(findings),
        "current_risk_group_count": len(groups),
        "current_risk_types": sorted(current_types),
        "new_risk_types": sorted(current_types - previous_types),
        "persistent_risk_types": sorted(current_types & previous_types),
        "resolved_risk_types": sorted(previous_types - current_types),
        "routing_strategy": routing_strategy,
        "current_tool_outcomes": current_nodes,
        "decision_count": len(scan_decisions or []),
        "lessons": lessons,
    }
    result["context_digest"] = {
        "scan_count": context.get("scan_count", 0),
        "previous": previous,
        "new_risk_types": result["new_risk_types"],
        "persistent_risk_types": result["persistent_risk_types"],
        "resolved_risk_types": result["resolved_risk_types"],
        "tool_outcomes": current_nodes,
        "lessons": lessons,
    }
    return result


def compact_memory_context(context: dict[str, Any]) -> dict[str, Any]:
    digest = context.get("context_digest")
    if isinstance(digest, dict):
        return digest
    return {
        "scan_count": context.get("scan_count", 0),
        "previous": context.get("previous"),
        "new_risk_types": (context.get("new_risk_types") or [])[:8],
        "persistent_risk_types": (context.get("persistent_risk_types") or [])[:8],
        "resolved_risk_types": (context.get("resolved_risk_types") or [])[:8],
        "lessons": (context.get("lessons") or [])[:8],
    }


def save_snapshot(
    db: Session,
    *,
    target: str,
    task_id: str,
    status: str,
    findings: list[dict[str, Any]],
    groups: list[dict[str, Any]],
) -> AssetSnapshot:
    existing = db.query(AssetSnapshot).filter(AssetSnapshot.task_id == task_id).one_or_none()
    if existing is None:
        existing = AssetSnapshot(
            asset_key=asset_key(target),
            target=target,
            task_id=task_id,
            status=status,
            finding_count=len(findings),
            risk_group_count=len(groups),
            severity_counts=severity_summary(findings),
            risk_types=risk_type_summary(groups),
            created_at=datetime.now().astimezone(),
        )
        db.add(existing)
    else:
        existing.status = status
        existing.finding_count = len(findings)
        existing.risk_group_count = len(groups)
        existing.severity_counts = severity_summary(findings)
        existing.risk_types = risk_type_summary(groups)
    db.commit()
    db.refresh(existing)
    return existing


def asset_history(db: Session, key: str, limit: int = 50) -> list[AssetSnapshot]:
    return (
        db.query(AssetSnapshot)
        .filter(AssetSnapshot.asset_key == key)
        .order_by(AssetSnapshot.created_at.desc())
        .limit(max(1, min(limit, 200)))
        .all()
    )


def list_assets(db: Session) -> list[dict[str, Any]]:
    rows = db.query(AssetSnapshot).order_by(AssetSnapshot.created_at.desc()).all()
    grouped: dict[str, list[AssetSnapshot]] = {}
    for row in rows:
        grouped.setdefault(row.asset_key, []).append(row)
    output = []
    for key, history in grouped.items():
        latest = history[0]
        previous = history[1] if len(history) > 1 else None
        output.append(
            {
                "asset_key": key,
                "target": latest.target,
                "scan_count": len(history),
                "latest_scan_at": latest.created_at.isoformat(),
                "latest_task_id": latest.task_id,
                "finding_count": latest.finding_count,
                "risk_group_count": latest.risk_group_count,
                "severity_counts": latest.severity_counts or {},
                "risk_types": latest.risk_types or [],
                "finding_delta": (
                    latest.finding_count - previous.finding_count if previous else latest.finding_count
                ),
                "previous_task_id": previous.task_id if previous else None,
            }
        )
    return sorted(output, key=lambda item: item["latest_scan_at"], reverse=True)


def total_snapshots(db: Session) -> int:
    return int(db.query(func.count(AssetSnapshot.id)).scalar() or 0)


def backfill_snapshots(db: Session) -> int:
    existing = {
        row[0]
        for row in db.query(AssetSnapshot.task_id).all()
    }
    created = 0
    for task in db.query(Task).order_by(Task.created_at.asc()).all():
        if task.id in existing or task.status not in {"completed", "failed", "cancelled"}:
            continue
        findings = list(task.findings or [])
        groups = list(task.risk_groups or [])
        if not groups and findings:
            groups = build_risk_groups(findings)
            task.risk_groups = groups
        save_snapshot(
            db,
            target=task.target,
            task_id=task.id,
            status=task.status,
            findings=findings,
            groups=groups,
        )
        created += 1
    return created
