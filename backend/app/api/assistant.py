from __future__ import annotations

import json
from typing import Any

import httpx
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..ai_config import load_ai_config
from ..db import Task, User, get_db
from ..memory import list_assets
from ..redaction import redact, redact_text
from ..schemas.assistant import (
    AssistantChatRequest,
    AssistantChatResponse,
    AssistantReference,
)
from ..security import get_current_user
from ..tool_registry import registry_for_api


router = APIRouter(prefix="/api/assistant", tags=["assistant"])


def _task_context(task: Task) -> dict[str, Any]:
    review = task.review_result or {}
    return {
        "task_id": task.id,
        "target": task.target,
        "status": task.status,
        "mode": task.mode,
        "tool_profile": task.tool_profile,
        "routing_strategy": task.routing_strategy or "hybrid_react",
        "findings_count": len(task.findings or []),
        "risk_groups": [
            {
                "title": item.get("title_zh") or item.get("vuln_type"),
                "severity": item.get("severity"),
                "instances": item.get("instance_count"),
                "sources": item.get("sources"),
            }
            for item in (task.risk_groups or [])[:8]
        ],
        "memory_lessons": (task.memory_context or {}).get("lessons", [])[:6],
        "review": {
            "verdict": review.get("verdict"),
            "summary_zh": review.get("summary_zh"),
            "confidence": review.get("confidence"),
            "flags": review.get("flags") or [],
        },
    }


def _build_context(db: Session, task_id: str | None) -> dict[str, Any]:
    assets = list_assets(db)[:8]
    tasks = db.query(Task).order_by(Task.created_at.desc()).limit(8).all()
    selected = db.get(Task, task_id) if task_id else None
    return {
        "assets": [
            {
                "target": item["target"],
                "scan_count": item["scan_count"],
                "finding_count": item["finding_count"],
                "high_risk": int(item.get("severity_counts", {}).get("critical", 0))
                + int(item.get("severity_counts", {}).get("high", 0)),
                "risk_types": item.get("risk_types", [])[:6],
            }
            for item in assets
        ],
        "recent_tasks": [
            {
                "task_id": item.id,
                "target": item.target,
                "status": item.status,
                "routing_strategy": item.routing_strategy or "hybrid_react",
                "findings_count": len(item.findings or []),
            }
            for item in tasks
        ],
        "selected_task": _task_context(selected) if selected else None,
        "tool_registry": registry_for_api(),
    }


def _fallback_answer(message: str, context: dict[str, Any]) -> str:
    text = message.lower()
    selected = context.get("selected_task")
    if selected and any(word in text for word in ("这个任务", "当前任务", "报告", "结论")):
        risks = "、".join(
            f"{item.get('title')}({item.get('severity')})"
            for item in selected.get("risk_groups", [])[:4]
        ) or "暂无风险组"
        review = selected.get("review")
        review_text = (
            f"审核结论：{review.get('summary_zh')}"
            if review and review.get("summary_zh")
            else "当前任务没有独立审核结论"
        )
        return (
            f"任务 {selected.get('target')} 当前状态为 {selected.get('status')}，"
            f"共 {selected.get('findings_count', 0)} 个 Finding。主要风险：{risks}。"
            f"{review_text}。"
        )
    if any(word in text for word in ("高危", "风险", "资产", "优先")):
        assets = sorted(
            context.get("assets", []),
            key=lambda item: (item.get("high_risk", 0), item.get("finding_count", 0)),
            reverse=True,
        )[:5]
        if assets:
            return "优先关注：" + "；".join(
                f"{item['target']}（高危及以上 {item['high_risk']}，风险实例 {item['finding_count']}）"
                for item in assets
            )
        return "当前还没有已记录的资产风险数据。"
    if any(word in text for word in ("扫描", "策略", "工具", "架构")):
        return (
            "可选架构包括：hybrid_react（边执行边决策）、plan_execute（先生成完整计划）、"
            "fixed（固定顺序）和 multi_agent（主分析 + 独立审核）。"
            "建议首次扫描使用 hybrid_react，需要复现实验时使用 fixed 或 plan_execute。"
        )
    latest = context.get("recent_tasks") or []
    if latest:
        item = latest[0]
        return (
            f"最近一次任务是 {item['target']}，状态 {item['status']}，"
            f"架构 {item['routing_strategy']}，发现 {item['findings_count']} 个结果。"
        )
    return "我可以回答资产风险、任务状态、扫描策略和工具用途。"


def _llm_answer(message: str, context: dict[str, Any], config) -> str:
    endpoint = f"{config.base_url.rstrip('/')}/chat/completions"
    headers = {"Content-Type": "application/json"}
    if config.api_key:
        headers["Authorization"] = f"Bearer {config.api_key}"
    prompt = (
        "你是授权安全评估系统中的防守侧 AI 助手。"
        "只根据给定上下文回答，不虚构任务、漏洞或扫描结果。"
        "不得提供破坏性利用、口令爆破或横向移动步骤。"
        "回答使用简体中文，控制在 220 字以内。"
        f"\n用户问题：{message}"
        f"\n项目上下文：{json.dumps(redact(context), ensure_ascii=False)}"
    )
    response = httpx.post(
        endpoint,
        headers=headers,
        json={
            "model": config.model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.1,
            "max_tokens": 500,
        },
        timeout=None,
    )
    response.raise_for_status()
    return redact_text(
        str(response.json()["choices"][0]["message"]["content"]).strip()
    )


@router.post("/chat", response_model=AssistantChatResponse)
def chat(
    payload: AssistantChatRequest,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> AssistantChatResponse:
    context = _build_context(db, payload.task_id)
    config = load_ai_config(db)
    mode = "rules"
    model = ""
    if config.enabled and config.base_url and config.model:
        try:
            answer = _llm_answer(payload.message, context, config)
            mode = "llm"
            model = config.model
        except Exception as exc:
            answer = _fallback_answer(payload.message, context)
            mode = "rules_fallback"
            model = config.model
            context["llm_error"] = redact_text(str(exc))[:300]
    else:
        answer = _fallback_answer(payload.message, context)
    references = []
    if payload.task_id:
        references.append(AssistantReference(label="Task", value=payload.task_id))
    references.extend(
        AssistantReference(label="Asset", value=item["target"])
        for item in context.get("assets", [])[:3]
    )
    return AssistantChatResponse(
        answer=answer,
        mode=mode,
        model=model,
        references=references,
        suggestions=[
            "哪些资产风险最高？",
            "解释当前任务的主要风险",
            "四种 Agent 架构有什么区别？",
        ],
    )
