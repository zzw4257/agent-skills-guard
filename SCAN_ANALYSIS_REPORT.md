# Agent Skills Guard 扫描机制深度分析报告

## 1. 概述

Agent Skills Guard 是一个用于管理 Claude Code 技能和插件的安全防护工具。其核心功能之一是对技能（Skills）和插件（Plugins）进行静态代码安全扫描，以识别潜在的恶意行为、敏感信息泄露和高危操作。

本报告深入分析了该项目的扫描技术原理、实施方法、扫描对象及其局限性。

## 2. 扫描对象 (Scan Targets)

扫描器主要针对以下对象进行安全检测：

*   **技能 (Skills):** 存储在本地（如 `~/.claude/skills`）或从 GitHub 下载的技能目录。
*   **插件 (Plugins):** 安装在本地的 Claude Code 插件目录。
*   **目标文件类型:** 扫描器会根据文件扩展名智能应用不同的规则集，主要关注脚本和代码文件：
    *   **脚本:** `.sh`, `.bash`, `.zsh`, `.ps1`, `.bat`, `.cmd`
    *   **代码:** `.py`, `.js`, `.ts`, `.go`, `.java`, `.php`, `.rb`, `.rs` 等
    *   **配置:** `.json`, `.yaml` (部分涉及反序列化风险)
    *   **文档:** `SKILL.md` (会进行全文扫描)

## 3. 技术原理 (Technical Principles)

### 3.1 静态模式匹配 (Static Pattern Matching)
核心机制基于正则表达式（Regular Expressions）。项目维护了一个名为 `PATTERN_RULES` 的规则库（位于 `src-tauri/src/security/rules.rs`），包含约 80+ 条安全规则。

*   **RegexSet 优化:** 为了提高性能，扫描器使用 `regex::RegexSet` 预编译所有规则的模式。在扫描文件每一行时，首先使用 `RegexSet` 进行一次性批量匹配，获取命中的规则索引，然后再针对性地获取详细规则信息。这种方法比逐条循环匹配 regex 快 3-5 倍。
*   **文件类型过滤:** 并非所有规则都应用于所有文件。`SecurityScanner::rule_applies_to_extension` 方法根据文件后缀名筛选适用的规则。例如，Python 相关的规则（如 `PY_EVAL`）只会应用于 `.py` 文件，而通用的密钥泄露规则则应用于所有文本文件。

### 3.2 评分系统 (Scoring System)
采用“扣分制”的安全评分机制：
*   **初始分:** 100 分。
*   **权重扣分:** 每命中一个规则，根据该规则定义的 `weight` 进行扣分。
*   **衰减机制:** 如果同一个规则在同一个文件中多次命中，后续命中的扣分会进行衰减（`weight * (1.0 - DECAY^count) / (1.0 - DECAY)`），避免因单一问题的重复出现导致分数过低。
*   **安全等级:** 根据最终分数划分为 Safe (90-100), Low Risk (70-89), Medium Risk (50-69), High Risk (30-49), Critical Risk (0-29)。

### 3.3 硬触发机制 (Hard Triggers)
部分规则被标记为 `hard_trigger: true`。一旦检测到这些规则（如 `rm -rf /`，`curl | bash`，恶意符号链接），无论当前分数如何，都会直接将 `blocked` 状态置为 `true`，强制阻止安装或运行。

### 3.4 并行处理 (Parallelism)
*   **多技能并行:** 在扫描所有已安装技能时（`scan_all_installed_skills`），使用了 `rayon` 库进行并行迭代（`par_iter`）。系统根据 CPU 核心数自动调整并发线程数（默认 3，最大 8），显著加快了批量扫描的速度。
*   **单技能串行:** 单个技能目录内部的文件扫描目前是串行的（使用 `WalkDir` 遍历）。

## 4. 扫描方法与流程 (Methodology)

### 4.1 目录遍历
使用 `walkdir` 库递归遍历目标目录。
*   **深度限制:** 最大深度限制为 20 层 (`MAX_SCAN_DEPTH`)。
*   **文件数量限制:** 单次扫描限制最大文件数（如 2000 个），防止 DoS。
*   **忽略目录:** 自动跳过 `.git`, `node_modules`, `target`, `dist` 等常见的构建或依赖目录。
*   **符号链接:** 为了安全，扫描器**不跟随**符号链接，且如果发现指向目录外的恶意符号链接，会直接触发硬阻止。

### 4.2 文件读取与预处理
*   **大小限制:** 单个文件读取限制为 2MB (`MAX_BYTES_PER_FILE`)，超过部分被截断。
*   **编码检测:** 支持 UTF-8 及 UTF-16 (LE/BE) 编码检测。
*   **二进制检测:** 如果文件包含 NUL 字节且非 UTF-16，则被视为二进制文件并跳过扫描。

### 4.3 风险分类
规则被分为 8 大类：
1.  **Destructive:** 破坏性操作（如删除根目录、格式化磁盘）。
2.  **RemoteExec:** 远程代码执行（如管道执行脚本、反弹 Shell）。
3.  **CmdInjection:** 命令注入（如 `eval`, `os.system`）。
4.  **Network:** 异常网络连接（如 `curl -X POST`, `netcat`）。
5.  **Privilege:** 权限提升（如 `sudo`, 修改 `sudoers`）。
6.  **Secrets:** 敏感信息泄露（如 API Key, 私钥）。
7.  **Persistence:** 持久化后门（如 `crontab`, 注册表启动项）。
8.  **SensitiveFileAccess:** 敏感文件访问（如读取 `/etc/shadow`, 浏览器密码库）。

## 5. 技术架构图 (Technical Architecture)

```mermaid
graph TD
    A[用户/系统触发扫描] --> B{扫描类型?}
    B -- 批量扫描 (Scan All) --> C[Rayon 并行线程池]
    B -- 单个扫描 (Scan Single) --> D[SecurityScanner]

    C -->|分配任务| D

    subgraph "SecurityScanner (核心扫描逻辑)"
        D --> E[WalkDir 遍历目录]
        E --> F{文件过滤}
        F -- 忽略 --> G[跳过 (.git, node_modules等)]
        F -- 命中 --> H[读取文件内容]

        H --> I{预处理}
        I -- >2MB --> J[截断内容]
        I -- 二进制/图片 --> K[跳过]
        I -- UTF-16 --> L[解码为 UTF-8]
        I -- UTF-8 --> M[文本内容]

        M --> N[RegexSet 预筛选]
        N --> O{有命中模式?}
        O -- 无 --> P[文件安全]
        O -- 有 --> Q[提取详细规则 (Rules.rs)]

        Q --> R{规则匹配判定}
        R -->|按扩展名过滤| S[应用规则]

        S --> T[记录 MatchResult]
        T --> U{是否硬触发 (Hard Trigger)?}
        U -- 是 --> V[标记 Blocked = true]
        U -- 否 --> W[计算扣分 (Weight)]
    end

    W --> X[汇总结果]
    V --> X
    X --> Y[生成 SecurityReport]
    Y --> Z[入库/返回前端]
```

## 6. 局限性 (Limitations)

1.  **静态分析的局限:** 仅能检测代码中的文本模式，无法理解代码的运行时逻辑。如果恶意代码是通过复杂的逻辑动态生成的（且未命中 `eval` 等规则），可能无法检测。
2.  **混淆绕过:** 虽然包含了一些针对 Base64 编码执行命令的规则，但如果攻击者使用复杂的字符串拼接、自定义加密或混淆技术，Regex 可能无法匹配。
3.  **上下文缺失:** 无法确定某些敏感操作（如读取环境变量）是否为该技能的合法功能。这可能导致误报（False Positives），需要依赖“置信度”等级和人工判断。
4.  **文件覆盖范围:**
    *   跳过了 `node_modules` 等依赖目录，如果供应链攻击隐藏在深层依赖中，扫描器无法直接发现（除非扫描了整个依赖树，但这对性能影响巨大）。
    *   文件大小限制为 2MB，超大文件（如包含恶意 payload 的大文本）可能只扫描了头部。
5.  **语言支持:** 虽然支持主流语言，但对于较冷门的语言或新的攻击手法，规则库需要人工持续更新。

## 7. 总结

Agent Skills Guard 构建了一个高效、轻量级的本地安全扫描防线。它利用 Rust 的性能优势（RegexSet, Rayon）实现了快速的并行扫描，通过精心设计的规则库覆盖了常见的恶意行为。虽然作为静态分析工具有其固有的局限性，但作为“应用商店”模式下的第一道关卡，它能有效拦截绝大多数低级和中级的恶意脚本攻击，显著提升了用户使用社区技能的安全性。
