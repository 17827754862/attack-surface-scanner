# Agent Architecture Evaluation

- Ground truth: `evaluation\ground_truth_dvwa.yaml`
- Repetitions: 1
- Raw results: `evaluation\agent_architecture_results.csv`

| Strategy | Runs | Recall | Precision | FP Rate | Seconds | Decisions |
|---|---:|---:|---:|---:|---:|---:|
| fixed | 1 | 0.667 | 0.800 | 0.200 | 80.5 | 2.0 |

fixed: 固定扫描顺序，作为无智能编排基线。
| hybrid_react | 1 | 0.667 | 0.800 | 0.200 | 60.5 | 2.0 |

hybrid_react: 固定侦察后，由 AI 按已有证据逐步选择工具，即当前默认模式。
| plan_execute | 1 | 0.667 | 0.800 | 0.200 | 85.5 | 2.0 |

plan_execute: AI 首轮生成完整扫描计划，后续按计划执行。
| multi_agent | 1 | 0.667 | 0.800 | 0.200 | 65.5 | 2.0 |

multi_agent: 在 hybrid_react 基础上增加独立审核 Agent。

## Interpretation

- `fixed` is the deterministic baseline.
- `hybrid_react` balances adaptability and execution cost by choosing one tool at a time.
- `plan_execute` spends one planning call up front and then follows a stable plan.
- `multi_agent` adds an independent review call after analysis; it does not delete raw findings.
- Run this experiment only against authorized lab targets.
