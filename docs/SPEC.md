# 规格与数据契约（SPEC）· audit_rag_vault

本文档定义 `audit_rag_vault` 八个独立模块之间的数据契约、数学评分公式、状态不变量、误差容限以及异常原因码清单。

---

## 1. 模块依赖有向无环图（DAG）

- **底层基础设施**：`src/audit_rag_vault/core/vault_wal_db.py`（SQLite WAL 连接、UTC ISO-8601 解析、SHA-256 稳定摘要、原子 JSON 落盘、策略加载）
- **Level 0（相互独立）**：
  - `M1 workpaper_chunk_indexer`
  - `M2 followup_intent_tracker`
  - `M3 clearance_acl_gate`
  - `M5 revision_expiry_chain`
- **Level 1**：
  - `M4 dual_evidence_retriever` → 仅通过公开契约/服务门面引用 `M1`, `M3`, `M5`
- **Level 2**：
  - `M6 citation_span_verifier` → 仅通过公开契约/服务门面引用 `M1`, `M4`
- **Level 3**：
  - `M7 audit_rag_journal` → 仅通过公开契约引用 `M2`, `M4`, `M6`
- **Level 4**：
  - `M8 denial_disclosure_adjudicator` → 仅通过公开契约/服务门面引用 `M3`, `M7`（回查面原文裁剪另由编排层注入 `M5` 修订元数据查询）

跨模块导入严禁穿透目标子包私有算法实现文件，所有编排由 `cli.py` 与 `api.py` 串联。

---

## 2. 核心数据结构与字段约束

### 2.1 底稿切片与原文偏移（M1）

- 切片与词元统一使用半开字符区间 `[char_start, char_end)`，索引基准为原始未改写字符串 `raw_text`。
- 不变量：对任意 `IndexedChunk` 与 `OffsetToken`，严格满足：
  - `0 <= char_start < char_end <= len(raw_doc)`
  - `raw_doc[chunk.char_start : chunk.char_end] == chunk.raw_text`
  - `raw_doc[tok.char_start : tok.char_end] == tok.raw_surface`
- 字符级 NFKC 映射表 `span_map[i] = (raw_start, raw_end)` 将任意归一位点回溯至原文簇边界（含组合重音 `e + U+0301`、全角金额 `￥１，２８０，５００．００` 与 Emoji `📌`）。

### 2.2 多轮意图状态与束搜索改写（M2）

- 长度归一化目标（Wu Penalty）：
  $$\text{score}(y) = \frac{\sum_{t=1}^{L} \log P(y_t) + \gamma L}{\left(\frac{5 + L}{6}\right)^\alpha}, \quad \alpha \ge 0$$
- 防重复约束：候选扩展阶段同时阻止词项重复、连续复读与 `no_repeat_ngram_size`-gram 重复循环。
- 序列槽位标注（Viterbi BIO）：标签集 `{O, B-SUBJ, I-SUBJ, B-TOPIC, I-TOPIC, B-PERIOD, I-PERIOD}`，对非法转移（`O -> I-*` 或 `B-X -> I-Y (X != Y)`）施加硬掩码 `-1e9`。

### 2.3 项目组密级与半开授权窗（M3）

- 密级偏序：`PUBLIC (0) < INTERNAL (1) < CONFIDENTIAL (2) < CORE_WORKPAPER (3)`。
- 授权窗采用严格半开区间 `[grant_start, grant_end)`（UTC 规范化）：
  - 生效条件：`not revoked and grant_start <= query_ts < grant_end`
  - 相邻窗 `[t0, t1)` 与 `[t1, t2)` 在接缝时刻 `t1` 仅激活后一段，无重算亦无空窗。
- 前置裁剪原则：所有不满足项目范围 `engagement_id`、密级等级或授权时间窗的底稿必须在 BM25 与向量计算之前剔除，不参与 IDF 统计与排序。

### 2.4 底稿修订链、生效窗与缓存指纹（M5）

- 状态枚举：`DRAFT | ACTIVE | SUPERSEDED | REVOKED`。
- 环检测（DFS 三色标记）：对 `revision_id -> supersedes_id` 边集检测自环与多跳环，发现即抛 `REVISION_CYCLE_DETECTED` 并附环路径。
- 生效窗重叠拦截：同一 `workpaper_id` 下任意两条 `ACTIVE` 修订的半开窗 `[s1, e1)` 与 `[s2, e2)` 若满足 `max(s1, s2) < min(e1, e2)` 即抛 `REVISION_WINDOW_OVERLAP`；首尾相接 `e1 == s2` 允许。
- 缓存失效指纹：
  $$\text{composite\_key} = \text{SHA256}(\text{code\_version} \parallel \text{policy\_digest} \parallel \text{lineage\_digest})$$
  下游检索缓存键额外并入 `acl_digest` 与 `config_digest`，任一版本替代/撤销、授权变更或超参修改即自动失效重算。

### 2.5 双路 RRF 秩融合与 IPS 纠偏（M4）

- 词法通道：在通过 M3 与 M5 前置过滤的活跃授权切片子集上计算 Okapi BM25（科目代码匹配加权 `2.4x`）。
- 语义通道：基于 BLAKE2b 确定性特征哈希与审计概念轴投影至 `D=64` 维 L2 单位向量计算余弦相似度。
- 秩融合与逆倾向纠偏：
  $$\text{RRF}(d) = \frac{w_{\text{lex}}}{k_{\text{rrf}} + r_{\text{lex}}(d)} + \frac{w_{\text{sem}}}{k_{\text{rrf}} + r_{\text{sem}}(d)}$$
  $$\text{IPS}(d) = 1 + \beta \cdot \ln\!\left(\min\!\left(3.0,\, r_{\text{exp}}(d)^{\gamma_{\text{ips}}}\right)\right) \cdot \mathbb{I}[\text{lex}(d)>0 \land \text{sem}(d)>0]$$
  由于秩序与正负符号门控对任意正尺度乘子 $c > 0$ 不变，将词法或语义原始分放大 `250x` 后融合排序严格一致。

### 2.6 逐句引用核验、温度校准与 OOD 拒识（M6）

- 温度缩放概率：$\hat{p} = \sigma(z / T)$，其中 $T > 0$ 通过最小化二元负对数似然（NLL）拟合，显著降低期望校准误差（ECE）：
  $$\text{ECE} = \sum_{b=1}^{B} \frac{|I_b|}{N} \left|\text{acc}(I_b) - \text{conf}(I_b)\right|$$
- 自由能 OOD 指标：$E(z_1,\dots,z_k) = -T \log \sum_i \exp(z_i / T)$，当 $E > \tau_{\text{ood}}$ 或 $\hat{p} < p_{\min}$ 或词项覆盖不足时明确拒识。
- 数值核验：开启 `strict_numeric_match` 时，输出句中出现的全部规范化金额与百分比必须在所引原文片段中逐项存在。

### 2.7 合规台账与零泄密断言（M7）

- 零泄密不变量：
  $$(\text{cited\_revisions} \cup \text{returned\_hits}) \cap (\text{blocked\_revisions} \cup \text{pruned\_revisions}) = \emptyset$$
- 违反零泄密断言时拒绝写入台账并抛出 `COMPLIANCE_LEAKAGE_VIOLATION`。
- 导出采用「同目录临时文件 + `fsync` + `os.replace`」原子替换，避免半写入损坏文件。
- **幂等记账不变量**：调用方提供 `request_id`（业务单号）时，`entry_id = JRN-\text{SHA256}(\text{request\_id})[:14]`，台账以 `INSERT ... ON CONFLICT(entry_id) DO NOTHING` 落盘；同单重试返回首次持久化的条目并标记 `deduplicated=true`，聚合指标 `total_queries` 不重复计数，`deduplicated_retries` 计数器递增。未提供 `request_id` 时按会话轮次内容派生条目键，每轮独立记账。

### 2.8 拒答披露口径裁定与原文裁剪（M8）

- 口径枚举：`EXPLICIT_INTERCEPT_NOTICE`（明示拦截 + 提权引导）/ `OPAQUE_NO_MATCH`（统一模糊拒答）/ `NOT_REQUIRED`（非安全拒答直通）。
- 策略模式 `disclosure.mode`：`explicit`（强制明示）/ `opaque`（强制模糊）/ `adaptive`（默认，按信号裁定）。
- 自适应裁定规则（按序适用）：
  1. 拒绝原因命中不可信集合 `{GRANT_REVOKED, NO_ACTIVE_GRANT, ENGAGEMENT_SCOPE_MISMATCH}` → 模糊（`PRINCIPAL_NOT_IN_GOOD_STANDING`）；
  2. 该审计师历史越权拒答数 `>= probe_threshold` → 模糊并标记 `probe_detected`（`REPEATED_PROBE_PATTERN`）；
  3. 持有有效授权且角色属于 `explicit_roles` → 明示（`ELEVATION_PATH_AVAILABLE`），文案含提权通道但**不回显科目代码/版本号**；
  4. 其余 → 模糊（`NO_ELEVATION_PATH`）。
- 模糊口径对外同形要求：对外拒答码恒为 `ABSTAIN_OOD_LOW_CONFIDENCE`；对外文案按该请求者可检索语料镜像真实无匹配形态——`eligible_chunk_count = 0` 时用空库拒识文案，否则用校准 OOD 拒识文案；对外 `blocked_unauthorized_count` 归零。真实内部码、拦截计数与裁定理由仅留存于合规答复报告（台账 `disclosure` 字段）。
- 拒绝原因码裁剪：检索层上报的 `denied_reason_codes` 仅统计**所查项目组内**候选的拒绝原因，跨项目组候选的例行范围裁剪不污染主体信任信号。
- 回查面原文裁剪（回查底稿 `/api/revisions`、回查授权 `/api/grants`、台账回查/导出）：原文（`content`、`raw_text`、`quoted_raw`、落地句文本）仅当请求者在查看时刻持有覆盖该版本「项目组 + 密级」的有效授权时可见，否则替换为 `redaction_marker`；匿名请求者全部裁剪。授权列表对非特权请求者仅返回本人行；合规答复报告仅 `privileged_roles` 可调取。
- 跨项目组追问隔离：会话焦点状态绑定 `engagement_id`，追问轮次项目组变更时清空继承焦点（科目/主题/期间）后再改写，置 `cross_engagement_reset=true` 并记入台账。

---

## 3. 错误码与拒识码表

| 代码 | 所属模块 | 触发条件 |
|---|---|---|
| `INVALID_TIMESTAMP` | core | 非法 ISO-8601 时间戳格式 |
| `INVALID_GRANT_WINDOW` | M3 | 授权窗 `grant_end <= grant_start` |
| `ENGAGEMENT_SCOPE_MISMATCH` | M3 | 底稿不属于当前审计项目组 |
| `GRANT_WINDOW_EXPIRED` | M3 | 查询时刻位于授权窗右端点或之后 |
| `GRANT_REVOKED` | M3 | 对应授权记录已撤销 |
| `INSUFFICIENT_CLEARANCE_LEVEL` | M3 | 底稿密级高于审计师有效最高密级 |
| `REVISION_CYCLE_DETECTED` | M5 | 修订替代链存在自环或多跳环 |
| `REVISION_WINDOW_OVERLAP` | M5 | 同底稿存在两条生效窗重叠的活跃修订 |
| `ABSTAIN_UNAUTHORIZED` | M6 | 提问涉及越权密级或过期授权窗底稿 |
| `ABSTAIN_SUPERSEDED_ONLY` | M6 | 提问指向已替代或已作废底稿版本 |
| `ABSTAIN_OOD_LOW_CONFIDENCE` | M6 | 校准后置信度不足或域外问题触发拒识 |
| `ABSTAIN_UNGROUNDED_CLAIM` | M6 | 候选陈述存在数值篡改或原文偏移不匹配 |
| `COMPLIANCE_LEAKAGE_VIOLATION` | M7 | 台账落盘前检测到越权或失效版本泄密 |
| `JOURNAL_DEDUP_LOOKUP_FAILED` | M7 | 幂等冲突后回读原条目失败（防御性） |
| `COMPLIANCE_REPORT_FORBIDDEN` | M8 | 非特权角色调取合规答复报告（HTTP 403） |
| `COMPLIANCE_REPORT_NOT_FOUND` | M8 | 指定 entry_id/request_id 无对应台账条目（HTTP 404） |
