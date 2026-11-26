# REA 架构与三层 Workflow 概览

## 1. 架构：人、AI 和工具如何连接

```text
工程师 --直接执行 CLI------------------+
   |                                    |
   +--提出问题--> AI Agent --MCP--------+--> REA 应用层
                   ^                           |-- 调用分析引擎（如 Ghidra）
                   |                           `-- 管理证据和未决问题
            Skill / 领域参考手册
```

---

## 2. REA 里的三层 Workflow（一句话简介）

1. **Agent 调查方法论 / Skill 层（`.agents/skills/`）**：纯 Markdown 编写的顶层决策指南，教 AI Agent 判断何时使用 REA、按目标类型分流、如何排障以及按需查阅领域文档。
2. **MCP 引导式工作流（`src/contracts/promptContracts.ts`）**：定义在 TypeScript 中的专项任务 Prompt 模板，带参数与自动补全，运行时渲染成步骤剧本交给 AI Agent 执行。
3. **代码级分析工作流（`src/application/`）**：由 REA 进程直接执行的确定性 TypeScript 编排逻辑，负责校验输入、调用底层引擎并封装标准化 Evidence，CLI 与 MCP 共用。

---

## 3. 三层 Workflow 对比

| 维度                 | 代码级分析工作流 (`src/application/`)  | MCP 引导式工作流 (`src/contracts/promptContracts.ts`)     | Agent 调查方法论 / Skill 层 (`.agents/skills/`)                |
| -------------------- | -------------------------------------- | --------------------------------------------------------- | -------------------------------------------------------------- |
| **执行者**           | REA 进程（TS 代码）直接执行            | AI Agent 按 Prompt 步骤执行                               | AI Agent 按方法论自主决策                                      |
| **触发方式**         | CLI 命令或 MCP Tool 调用               | 用户/客户端显式选用某个 MCP Prompt（可带参数）            | Agent 根据用户意图自动匹配加载 `SKILL.md`                      |
| **确定性**           | **确定性**：固定编排与校验             | **半结构化**：有明确步骤与推荐工具列表，细节由 Agent 发挥 | **原则性/开放式**：给判断标准、路线选择和避坑纪律              |
| **作用粒度**         | **单个工具内部**的执行与 Evidence 封装 | **某一类具体任务**的多工具串联剧本                        | **全局视角**：何时该用 REA、按目标类型分流、按需读哪份 `docs/` |
| **脱离 AI 能否运行** | **能**（CLI / MCP 共用）               | **不能**（只输出任务提示词）                              | **不能**（纯指导文档，供兼容 Skill 的 Agent 读取）             |

**类比**：

- **代码级工作流** = 化验仪器内部程序（放入样本 → 出标准化化验单）。
- **MCP 引导式工作流** = 针对某类检查的专项 SOP（带具体参数，一步步列明先开什么单、再做什么检查）。
- **Skill 层** = 医生的临床诊疗手册（决定要不要用这套仪器、不同病症走哪条分诊路线、以及什么时候去查专科参考书）。

---

## 4. 三个真实例子

### 示例 1：代码级分析工作流（`src/application/go/GoBinaryService.ts`）

`inspect_go_binary` 工具的实际执行流程，纯确定性 TypeScript 逻辑，不依赖 AI：

```ts
// 1. 检查任务是否被取消
if (options?.signal?.aborted) return err(new AnalysisCancelledError(...));

// 2. 用 Zod 校验入参，确保是绝对路径
const input = inspectGoBinaryInputSchema.safeParse(rawInput);
if (!isAbsolute(input.data.path)) return err(new AnalysisInputError(...));

// 3. 调用底层 Provider 读取 Go 二进制信息
const inspected = await this.provider.inspect(input.data, options);

// 4. 校验输出格式，并确认目标路径没被篡改
const report = goBinarySchema.safeParse(inspected.value);

// 5. 规范化架构名（如 amd64 -> x86_64），封装成标准 Evidence 返回
return completeProviderEvidence(createEvidence({ path, sha256, format, architecture }, ...));
```

### 示例 2：MCP 引导式工作流（`src/contracts/promptContracts.ts`）

“对比两个应用版本”的声明式 Prompt 契约，运行时由 `renderGuidedPrompt()` 渲染成提示词交给 Agent：

```ts
{
  name: "compare_application_versions",
  title: "Compare application versions",
  objective: "Identify evidence-backed artifact, function, and observed runtime differences...",
  arguments: {
    left_target_path: required("Absolute path to the earlier or baseline target"),
    right_target_path: required("Absolute path to the later or candidate target"),
    left_manifest_id: optional("...", "manifest"), // 支持会话自动补全
  },
  steps: [
    {
      tools: ["open_binary", "inspect_artifact"], // 编译期强类型校验工具名
      instruction: "For each supplied target path, open that target before inspection...",
    },
    // ...后续对比步骤，以及用 record_unknown 记录未解问题
  ],
}
```

### 示例 3：Agent Skill 工作流（`.agents/skills/reverse-engineer-anything/SKILL.md`）

面向用户的纯 Markdown 决策树与避坑指南：

```markdown
---
name: reverse-engineer-anything
description: Reverse engineer native, managed, Electron/JavaScript, packaged,
  firmware, and browser targets with REA... Skip REA for ordinary source-repository
  architecture analysis.
---

# REA

## 1. 先判断该不该用 REA

- 只有在分析编译产物/安装包/反编译/运行时行为时才用 REA；
- 普通源码仓库的架构分析直接用常规代码工具，不要启动 REA。

## 2. 按需连接与排障（不要每次都跑 setup）

- 如果 MCP 工具已就绪，直接开工；
- 如果缺失或报错，先只读运行 `npx -y rea-agents@latest doctor --client <client> --json` 诊断，
  再按需走 `setup --dry-run` 经用户批准后修复；
- 必要时可用 CLI 兜底（如 `npx -y rea-agents@latest analyze-javascript-application ...`）。

## 3. 按目标类型分流（Route the target first）

- ASAR / Electron JS 目录 → 直接调 `analyze_javascript_application`
- ZIP / APK / IPA 压缩包清单 → 先 `open_binary`，再 `inspect_artifact`
- Android APK 代码/类/方法 → 调 `inspect_android_package`
- 固件镜像 → 调 `inspect_firmware_regions`（需要细节时再读 `docs/firmware-analysis.md`）
- .NET NativeAOT → 走 Ghidra 原生分析，按需读取 `references/native-and-artifacts.md`
```
