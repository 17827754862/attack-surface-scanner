# 国赛能力升级说明

## 1. 背景

本版本在原有攻击面扫描流程上增强 Agent 工程能力，重点回答四个问题：

1. 系统采用什么 Agent 工作模式，为什么。
2. 工具如何封装和描述，模型如何选择。
3. 每次扫描如何形成可复用经验。
4. 如何通过独立审核降低分析结论过度推断的风险。

默认行为保持为 `hybrid_react`，不传 `routing_strategy` 的旧客户端仍使用原流程。

## 2. 四种编排策略

| 策略 | 流程 | 适用场景 |
|---|---|---|
| `fixed` | 固定顺序调用扫描工具 | 基线、复现实验、禁用 AI |
| `hybrid_react` | 固定侦察后，观察结果并逐步选择下一工具 | 默认生产路径 |
| `plan_execute` | AI 首轮生成完整计划，再按计划顺序执行 | 验证计划质量与执行稳定性 |
| `multi_agent` | 混合 ReAct 执行，分析完成后由独立审核 Agent 复核 | 高可信报告和国赛演示 |

![四种编排策略选择](screenshots/national-upgrade/routing-strategy.png)

任务提交字段：

```json
{
  "target": "http://dvwa",
  "auth_ref": "local-dvwa",
  "mode": "active",
  "tool_profile": "full_agent",
  "routing_strategy": "multi_agent",
  "authorization_confirmed": true
}
```

## 3. 工具注册与描述

`backend/app/tool_registry.py` 统一描述扫描工具的：

- 适配器名称
- 用途
- 最佳适用条件
- 执行成本
- 风险级别
- 依赖输入

动态编排器和规划器接收结构化候选工具，而不是只接收节点名称。能力接口同时把
`agent_nodes` 和 `agent_descriptions` 合并到工具状态中。

## 4. 经验记忆

原有 `memory.py` 只保存资产快照和风险类型变化。新版本增加：

- 最近扫描策略
- 工具成功与失败次数
- 最近风险变化
- 自动生成的压缩经验条目
- 供 AI 使用的 `context_digest`

每条经验都会限制长度并去重，下一轮扫描只注入摘要，避免把全部历史记录塞进上下文。

## 5. 审核 Agent

`multi_agent` 策略在 `llm_summarize` 后进入 `reviewer` 节点。审核 Agent：

- 检查风险组是否有证据支持
- 标记可能的过度推断
- 检查是否遗漏明显风险
- 输出 `pass`、`needs_review` 或 `revise`

审核 Agent 不修改或删除原始 Finding，审核结果独立保存在任务
`review_result` 字段，并显示在任务详情和报告页面。

## 6. 只读 AI 助手

`POST /api/assistant/chat` 接收：

```json
{
  "message": "哪些资产风险最高？",
  "task_id": "optional-task-id"
}
```

已配置模型时使用模型回答；模型不可用时回退确定性的风险排序和任务摘要。助手只读取
已有授权上下文，不直接执行扫描或扩大目标范围。

![只读 AI 助手](screenshots/national-upgrade/assistant.png)

## 7. 架构实验

运行：

```powershell
python evaluation/run_agent_architecture.py --repetitions 1 --task-timeout 2400
```

快速链路验证可固定轻量工具组合，避免把重型扫描时间混入架构对比：

```powershell
python evaluation/run_agent_architecture.py --mode active --tool-profile validation_only --validation-level safe --repetitions 1 --task-timeout 900
```

脚本会针对同一 DVWA Ground Truth 比较四种策略的：

- Recall
- Precision
- False-positive rate
- 扫描耗时
- 决策次数
- 计划长度
- 审核结论

实验必须依赖真实后端、Worker、靶场和 AI 配置。仅存在脚本不代表已经获得实验结论。

## 8. 当前限制

- `plan_execute` 和 `multi_agent` 在未配置 AI 时会安全降级为固定流程或跳过审核。
- 审核 Agent 依赖模型质量，不能替代原始证据或人工确认。
- 经验记忆目前使用任务历史和确定性摘要，不包含向量数据库。
