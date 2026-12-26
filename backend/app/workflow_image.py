from __future__ import annotations

import html
import math
import os
import re
from pathlib import Path
from typing import Any


NODE_META = {
    "auth_gate": ("授权门禁", "Authorization", "guard"),
    "recon": ("资产发现", "Asset discovery", "subfinder"),
    "dns_resolve": ("DNS 解析", "DNS resolution", "dnsx"),
    "takeover_check": ("子域接管", "Takeover check", "subjack"),
    "http_probe": ("HTTP 探测", "HTTP probing", "httpx"),
    "port_scan": ("端口服务", "Port scan", "nmap"),
    "credential_session_analysis": (
        "认证会话",
        "Auth & session",
        "auth analyzer",
    ),
    "router": ("条件路由", "Conditional router", "decision"),
    "web_scan": ("Web 动态扫描", "Active web scan", "zap"),
    "nuclei_scan": ("模板漏洞", "Template scan", "nuclei"),
    "js_secret_scan": ("前端密钥", "Secret scan", "gitleaks"),
    "api_fuzz": ("API 契约", "API contract", "schemathesis"),
    "k8s_audit": ("K8s 基线", "K8s audit", "kubescape"),
    "server_baseline": ("服务器基线", "Server baseline", "nikto + wapiti"),
    "active_validation": ("主动验证", "Active validation", "safe validators"),
    "host_vuln_scan": ("主机漏洞", "Host vulnerabilities", "openvas"),
    "merge_and_score": ("归一化评分", "Merge & score", "dedup"),
    "llm_summarize": ("AI 研判", "AI analysis", "optional llm"),
    "reviewer": ("审核 Agent", "Independent review", "review agent"),
    "report": ("报告生成", "Report", "jinja2 + mermaidx"),
}

NODE_TOOL = {node: values[2] for node, values in NODE_META.items()}
SCAN_NODES = (
    "web_scan",
    "nuclei_scan",
    "js_secret_scan",
    "api_fuzz",
    "k8s_audit",
    "server_baseline",
    "active_validation",
    "host_vuln_scan",
)
STATUS_CLASS = {
    "done": "done",
    "completed": "done",
    "running": "running",
    "resuming": "running",
    "failed": "failed",
    "blocked": "failed",
    "skipped": "skipped",
    "pending": "pending",
    "queued": "pending",
    "cancelled": "skipped",
}
WORKFLOW_FONT_FAMILY = "WorkflowSans"
WORKFLOW_FONT_CANDIDATES = (
    "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    r"C:\Windows\Fonts\simhei.ttf",
    r"C:\Windows\Fonts\msyh.ttc",
)
_workflow_font_family = ""


def _summary(value: Any, limit: int = 54) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if len(text) > limit:
        text = text[: limit - 3].rstrip() + "..."
    return html.escape(text, quote=True)


def _label(node: str, summary: str, sequence: int) -> str:
    title_zh, title_en, tool = NODE_META[node]
    label = (
        f"<small>STEP {sequence:02d}</small><br/>"
        f"{title_zh}<br/>{title_en}<br/><b>{html.escape(tool)}</b>"
    )
    if summary:
        label += f"<br/>{_summary(summary)}"
    return label


def _workflow_font() -> str:
    global _workflow_font_family
    if _workflow_font_family:
        return _workflow_font_family
    configured = os.getenv("WORKFLOW_CJK_FONT", "").strip()
    candidates = (configured, *WORKFLOW_FONT_CANDIDATES) if configured else WORKFLOW_FONT_CANDIDATES
    path = next((item for item in candidates if item and Path(item).is_file()), "")
    if not path:
        return ""
    try:
        import novasvg.fonts as fonts

        fonts.add_font_face_from_file("WorkflowSans", False, False, path)
        fonts.add_font_face_from_file("WorkflowSans", True, False, path)
        _workflow_font_family = "WorkflowSans"
    except Exception:
        return ""
    return _workflow_font_family


def _visible_trace(
    trace: list[dict[str, Any]],
    node_status: dict[str, str],
) -> tuple[list[str], dict[str, dict[str, Any]]]:
    order: list[str] = []
    entries: dict[str, dict[str, Any]] = {}
    for item in trace:
        node = str(item.get("node_name") or "")
        if node not in NODE_META:
            continue
        status = str(item.get("status") or "done").lower()
        if status in {"skipped", "pending", "cancelled"}:
            continue
        if node not in entries:
            order.append(node)
        entries[node] = {
            "status": status,
            "summary": str(item.get("output_summary") or ""),
            "error": str(item.get("error") or ""),
        }
    for node, status in node_status.items():
        if node not in NODE_META or node in entries:
            continue
        state = str(status or "pending").lower()
        if state in {"pending", "skipped", "cancelled"}:
            continue
        order.append(node)
        entries[node] = {"status": state, "summary": "", "error": ""}
    return order, entries


def build_mermaid(trace: list[dict[str, Any]], node_status: dict[str, str]) -> str:
    order, entries = _visible_trace(trace, node_status)
    lines = [
        f'%%{{init: {{"theme":"base","themeVariables":{{"fontFamily":"{WORKFLOW_FONT_FAMILY}","fontSize":"14px","lineColor":"#8ab4f8","edgeLabelBackground":"transparent","background":"transparent","primaryColor":"#ffffff","primaryTextColor":"#202124","primaryBorderColor":"#c6dafc","clusterBkg":"transparent","clusterBorder":"#d2e3fc"}},"flowchart":{{"curve":"basis","htmlLabels":true,"nodeSpacing":42,"rankSpacing":74}}}}}}%%',
        "flowchart TB",
        "  classDef done fill:#edf8f1,stroke:#61aa83,stroke-width:2px,color:#1e6b43",
        "  classDef running fill:#e8f0fe,stroke:#1a73e8,stroke-width:2px,color:#0b57d0",
        "  classDef failed fill:#fff0ee,stroke:#de6c63,stroke-width:2px,color:#a50e0e",
        "  classDef skipped fill:#f6f7f9,stroke:#c6cdd8,stroke-width:1px,color:#7a838f,stroke-dasharray:5 5",
        "  classDef pending fill:#f3f7ff,stroke:#b7cdf4,stroke-width:1px,color:#55709d",
        "  classDef terminal fill:#dbe8ff,stroke:#0b57d0,stroke-width:2px,color:#0842a0",
        '  START(["开始扫描<br/>Scan start"]):::terminal',
    ]
    if not order:
        lines.extend(
            [
                '  subgraph ROW1["01 执行阶段 / Execution stage"]',
                "    direction TB",
                '    EMPTY["尚未产生扫描数据"]:::pending',
                "    START --> EMPTY",
                "  end",
                "  style ROW1 fill:transparent,stroke:#d2e3fc,color:#42608f",
            ]
        )
        return "\n".join(lines)

    row_count = 1 if len(order) <= 6 else 2 if len(order) <= 10 else 3
    row_size = math.ceil(len(order) / row_count)
    rows = [order[index : index + row_size] for index in range(0, len(order), row_size)]

    for row_index, row in enumerate(rows, start=1):
        lines.append(
            f'  subgraph ROW{row_index}["{row_index:02d} 串行执行链 / Sequential chain"]'
        )
        lines.append("    direction LR")
        for index, node in enumerate(row, start=1):
            entry = entries[node]
            sequence = (row_index - 1) * row_size + index
            label = _label(node, entry.get("summary", ""), sequence)
            if node == "router":
                lines.append(f'    {node}{{{{"{label}"}}}}')
            elif node == "report":
                lines.append(f'    {node}(["{label}"])')
            else:
                lines.append(f'    {node}["{label}"]')
        if row_index == 1:
            lines.append(f"    START --> {row[0]}")
        for current, next_node in zip(row, row[1:]):
            lines.append(f"    {current} --> {next_node}")
        lines.append("  end")
    for previous, current in zip(rows, rows[1:]):
        lines.append(f"  {previous[-1]} --> {current[0]}")
    for node in order:
        state = str(entries[node].get("status") or node_status.get(node) or "pending").lower()
        lines.append(f"  class {node} {STATUS_CLASS.get(state, 'pending')}")
    for row_index in range(1, len(rows) + 1):
        lines.append(
            f"  style ROW{row_index} fill:transparent,stroke:#d2e3fc,color:#42608f"
        )
    lines.append("  linkStyle default stroke:#8ab4f8,stroke-width:1.4px")
    return "\n".join(lines)


def render_workflow(
    task_id: str,
    trace: list[dict[str, Any]],
    node_status: dict[str, str],
    output_dir: str,
) -> dict[str, str | None]:
    root = Path(output_dir) / task_id
    root.mkdir(parents=True, exist_ok=True)
    mmd = build_mermaid(trace, node_status)
    mmd_path = root / "workflow.mmd"
    mmd_path.write_text(mmd, encoding="utf-8")
    png_path = root / "workflow.png"
    os.environ.setdefault("TMPDIR", "/tmp")
    try:
        import mermaidx

        _workflow_font()
        rendered = mermaidx.render(
            mmd,
            theme="base",
            config={
                "themeVariables": {
                    "fontFamily": WORKFLOW_FONT_FAMILY,
                    "background": "transparent",
                    "primaryColor": "#ffffff",
                    "primaryTextColor": "#202124",
                    "primaryBorderColor": "#c6dafc",
                    "lineColor": "#8ab4f8",
                    "edgeLabelBackground": "transparent",
                    "clusterBkg": "transparent",
                    "clusterBorder": "#d2e3fc",
                },
                "flowchart": {
                    "curve": "basis",
                    "htmlLabels": True,
                    "nodeSpacing": 34,
                    "rankSpacing": 58,
                }
            },
        )
        rendered.save(
            str(png_path),
            scale=2.0,
            background="transparent",
        )
    except Exception:
        png_path = None
    return {
        "mermaid": str(mmd_path),
        "png": str(png_path) if png_path else None,
    }
