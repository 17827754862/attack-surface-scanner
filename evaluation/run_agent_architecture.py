from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.dedup import normalize_vuln_type
from run_ablation import _metrics, _run_task, _token


STRATEGIES = {
    "fixed": "固定扫描顺序，作为无智能编排基线。",
    "hybrid_react": "固定侦察后，由 AI 按已有证据逐步选择工具，即当前默认模式。",
    "plan_execute": "AI 首轮生成完整扫描计划，后续按计划执行。",
    "multi_agent": "在 hybrid_react 基础上增加独立审核 Agent。",
}


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare agent routing architectures.")
    parser.add_argument("--api", default="http://127.0.0.1:8000")
    parser.add_argument("--username", default="admin")
    parser.add_argument("--password", default="admin")
    parser.add_argument(
        "--ground-truth",
        default=str(ROOT / "evaluation" / "ground_truth_dvwa.yaml"),
    )
    parser.add_argument(
        "--results",
        default=str(ROOT / "evaluation" / "agent_architecture_results.csv"),
    )
    parser.add_argument("--repetitions", type=int, default=1)
    parser.add_argument("--task-timeout", type=int, default=3600)
    parser.add_argument("--mode", default="full")
    parser.add_argument("--tool-profile", default="full_agent")
    parser.add_argument("--validation-level", default="safe")
    args = parser.parse_args()

    ground_truth = yaml.safe_load(
        Path(args.ground_truth).read_text(encoding="utf-8")
    )
    categories = dict(ground_truth.get("aliases") or {})
    for category in ground_truth.get("categories", []):
        categories.setdefault(category, [category.replace("_", " ")])
    categories = {
        normalize_vuln_type(category): aliases
        for category, aliases in categories.items()
    }

    token = _token(args.api, args.username, args.password)
    rows: list[dict[str, Any]] = []
    for strategy in STRATEGIES:
        for repetition in range(1, args.repetitions + 1):
            task, elapsed = _run_task(
                args.api,
                token,
                {
                    "target": ground_truth["target"],
                    "auth_ref": "local-dvwa",
                    "max_rps": 5,
                    "mode": args.mode,
                    "tool_profile": args.tool_profile,
                    "validation_level": args.validation_level,
                    "routing_strategy": strategy,
                    "authorization_confirmed": True,
                },
                args.task_timeout,
            )
            recall, precision, false_positive_rate, coverage = _metrics(
                task.get("findings", []),
                categories,
            )
            decisions = task.get("scan_decisions") or []
            row = {
                "strategy": strategy,
                "run": repetition,
                "status": task.get("status"),
                "routing_mode": task.get("routing_mode"),
                "findings": len(task.get("findings", [])),
                "risk_groups": len(task.get("risk_groups", [])),
                "recall": round(recall, 4),
                "precision": round(precision, 4),
                "false_positive_rate": round(false_positive_rate, 4),
                "coverage": round(coverage, 4),
                "elapsed_seconds": round(elapsed, 2),
                "decision_count": len(decisions),
                "plan_length": len(task.get("routing_plan") or []),
                "review_verdict": (task.get("review_result") or {}).get("verdict", ""),
                "task_id": task["id"],
            }
            rows.append(row)
            print(json.dumps(row, ensure_ascii=False))

    output = Path(args.results)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    report = ROOT / "docs" / "agent-architecture-evaluation.md"
    lines = [
        "# Agent Architecture Evaluation",
        "",
        f"- Ground truth: `{Path(args.ground_truth).relative_to(ROOT)}`",
        f"- Repetitions: {args.repetitions}",
        f"- Raw results: `{output.relative_to(ROOT)}`",
        "",
        "| Strategy | Runs | Recall | Precision | FP Rate | Seconds | Decisions |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for strategy, description in STRATEGIES.items():
        selected = [row for row in rows if row["strategy"] == strategy]
        mean = lambda key: sum(row[key] for row in selected) / max(1, len(selected))
        lines.append(
            f"| {strategy} | {len(selected)} | {mean('recall'):.3f} | "
            f"{mean('precision'):.3f} | {mean('false_positive_rate'):.3f} | "
            f"{mean('elapsed_seconds'):.1f} | {mean('decision_count'):.1f} |"
        )
        lines.append("")
        lines.append(f"{strategy}: {description}")
    lines.extend(
        [
            "",
            "## Interpretation",
            "",
            "- `fixed` is the deterministic baseline.",
            "- `hybrid_react` balances adaptability and execution cost by choosing one tool at a time.",
            "- `plan_execute` spends one planning call up front and then follows a stable plan.",
            "- `multi_agent` adds an independent review call after analysis; it does not delete raw findings.",
            "- Run this experiment only against authorized lab targets.",
        ]
    )
    report.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
