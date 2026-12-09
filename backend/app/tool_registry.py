from __future__ import annotations

from typing import Any


TOOL_SPECS: dict[str, dict[str, Any]] = {
    "web_scan": {
        "adapter": "zap",
        "purpose_zh": "对已确认的 HTTP 端点执行主动 Web 扫描，适合排查会话、配置和请求处理风险。",
        "best_for": ["需要登录态的页面", "复杂 Web 应用", "动态请求参数"],
        "cost": "high",
        "risk": "medium",
        "inputs": ["live_endpoints", "auth_session"],
    },
    "nuclei_scan": {
        "adapter": "nuclei",
        "purpose_zh": "使用固定模板集检查已知 CVE、默认页面和安全配置问题，成本较低。",
        "best_for": ["版本与指纹明确的目标", "常见 CVE 快速筛查", "补充确认已知风险"],
        "cost": "medium",
        "risk": "low",
        "inputs": ["live_endpoints", "fingerprints"],
    },
    "js_secret_scan": {
        "adapter": "gitleaks",
        "purpose_zh": "检查前端 JavaScript 和响应中的密钥、令牌和凭据泄漏。",
        "best_for": ["存在 JavaScript 资源", "单页应用", "前端配置暴露"],
        "cost": "low",
        "risk": "low",
        "inputs": ["live_endpoints", "javascript_assets"],
    },
    "api_fuzz": {
        "adapter": "schemathesis",
        "purpose_zh": "依据 OpenAPI/Swagger 契约验证 API 参数、状态码和认证边界。",
        "best_for": ["发现 Swagger/OpenAPI", "REST API", "接口参数校验"],
        "cost": "medium",
        "risk": "medium",
        "inputs": ["openapi_schema", "live_endpoints"],
    },
    "k8s_audit": {
        "adapter": "kubescape",
        "purpose_zh": "检查 Kubernetes 控制面和集群配置基线。",
        "best_for": ["开放 6443 端口", "Kubernetes 控制面", "容器平台配置"],
        "cost": "medium",
        "risk": "low",
        "inputs": ["open_ports", "k8s_endpoint"],
    },
    "server_baseline": {
        "adapter": "nikto+wapiti",
        "purpose_zh": "检查服务器配置、常见 Web 缺陷和参数级注入风险。",
        "best_for": ["Web 服务器基线", "参数级 SQLi/XSS/文件风险", "配置错误"],
        "cost": "high",
        "risk": "medium",
        "inputs": ["live_endpoints", "request_parameters"],
    },
    "active_validation": {
        "adapter": "safe-validators",
        "purpose_zh": "对候选风险执行低影响差分验证，减少纯工具规则误报。",
        "best_for": ["需要交叉确认的候选风险", "SQL 错误/布尔差分", "会话安全问题"],
        "cost": "medium",
        "risk": "low",
        "inputs": ["candidate_findings", "live_endpoints", "validation_level"],
    },
    "host_vuln_scan": {
        "adapter": "openvas",
        "purpose_zh": "执行主机层漏洞扫描，覆盖服务和系统组件风险。",
        "best_for": ["完整评估模式", "开放服务较多", "需要主机层覆盖"],
        "cost": "very_high",
        "risk": "medium",
        "inputs": ["resolved_hosts", "open_ports"],
    },
}


def describe_tools(
    nodes: list[str],
    capabilities: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    capabilities = capabilities or {}
    output = []
    for node in nodes:
        spec = TOOL_SPECS.get(node)
        if not spec:
            continue
        adapter = str(spec["adapter"])
        capability = capabilities.get(adapter)
        output.append(
            {
                "node": node,
                "adapter": adapter,
                "purpose_zh": spec["purpose_zh"],
                "best_for": list(spec["best_for"]),
                "cost": spec["cost"],
                "risk": spec["risk"],
                "inputs": list(spec["inputs"]),
                "available": (
                    bool(capability.get("available"))
                    if isinstance(capability, dict)
                    else None
                ),
            }
        )
    return output


def registry_for_api() -> dict[str, dict[str, Any]]:
    return {node: dict(spec) for node, spec in TOOL_SPECS.items()}
