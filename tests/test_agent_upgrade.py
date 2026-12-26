from __future__ import annotations

from types import SimpleNamespace

from app.api.assistant import _fallback_answer
from app.graph import nodes
from app.memory import complete_memory_context
from app.tool_registry import describe_tools


def _router_state(strategy: str) -> dict:
    return {
        "task_id": "agent-upgrade",
        "target": "http://dvwa",
        "mode": "active",
        "tool_profile": "full_agent",
        "routing_strategy": strategy,
        "live_endpoints": [{"url": "http://dvwa/index.php"}],
        "port_findings": [],
        "node_status": nodes.initial_node_status(),
        "execution_trace": [],
        "scan_decisions": [],
        "capabilities": {"zap": {"available": True}, "nuclei": {"available": True}},
        "memory_context": {
            "context_digest": {"lessons": ["优先验证已有 Web 端点"]}
        },
    }


def test_tool_registry_provides_llm_readable_descriptions() -> None:
    tools = describe_tools(
        ["web_scan", "nuclei_scan"],
        {"zap": {"available": True}, "nuclei": {"available": False}},
    )
    assert tools[0]["node"] == "web_scan"
    assert tools[0]["purpose_zh"]
    assert tools[0]["available"] is True
    assert tools[1]["available"] is False


def test_plan_execute_uses_generated_plan(monkeypatch) -> None:
    monkeypatch.setattr(
        nodes,
        "load_ai_config",
        lambda _db: SimpleNamespace(
            enabled=True,
            base_url="http://model.local/v1",
            model="test-model",
        ),
    )
    monkeypatch.setattr(
        nodes,
        "plan_scan_nodes",
        lambda **_kwargs: {
            "plan": ["nuclei_scan", "web_scan"],
            "reason": "先用低成本模板扫描补充证据",
            "confidence": 88,
            "usage": {"total_tokens": 120},
        },
    )
    update = nodes.node_router(_router_state("plan_execute"))
    assert update["next_scan_node"] == "nuclei_scan"
    assert update["routing_mode"] == "plan"
    assert update["routing_plan"] == ["nuclei_scan", "web_scan"]
    assert update["scan_decisions"][0]["usage"]["total_tokens"] == 120


def test_completed_router_preserves_ai_mode() -> None:
    state = _router_state("hybrid_react")
    state["live_endpoints"] = []
    state["routing_mode"] = "ai"
    state["routing_reason"] = "上一轮已由 AI 完成编排"
    state["routing_confidence"] = 91
    update = nodes.node_router(state)
    assert update["next_scan_node"] == "merge_and_score"
    assert update["routing_mode"] == "ai"
    assert update["routing_reason"] == "上一轮已由 AI 完成编排"
    assert update["routing_confidence"] == 91
    assert update["scan_decisions"][0]["source"] == "ai"


def test_reviewer_runs_only_for_multi_agent(monkeypatch) -> None:
    monkeypatch.setattr(
        nodes,
        "load_ai_config",
        lambda _db: SimpleNamespace(
            enabled=True,
            base_url="http://model.local/v1",
            model="test-model",
        ),
    )
    monkeypatch.setattr(
        nodes,
        "review_risk_analysis",
        lambda **_kwargs: {
            "verdict": "pass",
            "summary_zh": "证据与结论一致。",
            "summary_en": "Evidence is consistent.",
            "flags": [],
            "confidence": 93,
        },
    )
    state = _router_state("hybrid_react")
    state["llm_summary"] = {"text": "分析完成"}
    state["risk_groups"] = [{"key": "g1", "vuln_type": "xss"}]
    skipped = nodes.node_reviewer(state)
    assert skipped["node_status"]["reviewer"] == "skipped"

    state["routing_strategy"] = "multi_agent"
    reviewed = nodes.node_reviewer(state)
    assert reviewed["node_status"]["reviewer"] == "done"
    assert reviewed["review_result"]["verdict"] == "pass"


def test_memory_context_accumulates_lessons() -> None:
    context = {
        "scan_count": 2,
        "previous": {"risk_types": ["xss", "sqli"]},
        "lessons": ["上次 ZAP 成功。"],
    }
    memory = complete_memory_context(
        context,
        findings=[{"severity": "high"}],
        groups=[{"vuln_type": "xss"}],
        execution_trace=[
            {"node_name": "web_scan", "status": "done"},
            {"node_name": "nuclei_scan", "status": "failed"},
        ],
        scan_decisions=[{"node": "web_scan"}],
        routing_strategy="multi_agent",
    )
    assert memory["new_risk_types"] == []
    assert memory["resolved_risk_types"] == ["sqli"]
    assert any("web_scan" in item for item in memory["lessons"])
    assert memory["context_digest"]["tool_outcomes"]["failed"] == ["nuclei_scan"]


def test_assistant_fallback_prioritizes_risky_assets() -> None:
    answer = _fallback_answer(
        "哪些资产风险最高？",
        {
            "assets": [
                {"target": "http://a", "high_risk": 2, "finding_count": 5},
                {"target": "http://b", "high_risk": 9, "finding_count": 12},
            ]
        },
    )
    assert answer.index("http://b") < answer.index("http://a")
