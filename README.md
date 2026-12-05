> 本地环境准备见 [RUNNING.md](RUNNING.md)。当前执行环境不提供 Docker，不要先尝试 `docker compose`。

# audit_rag_vault · 内审底稿对话检索与项目组密级权限版本失效系统

基于 Python 3.11 纯标准库实现的企业内审底稿对话式检索增强（RAG）后端引擎。系统围绕「项目组密级前置裁剪」「底稿修订替代链版本失效」「逐句原文字符级引用核验」与「拒答披露口径裁定」四道防线设计，确保多轮审计核查问答过程中零越权泄密、零过期底稿引用、分布外问题显式拒识，且越权追问高密底稿时按裁定口径交出合规答复报告。

## 系统架构与八个独立功能模块

```text
用户多轮核查提问
  │
  ▼
[M2 followup_intent_tracker]  多轮指代消解 + 长度归一化防循环束搜索 + Viterbi 合法 BIO 槽位标注
  │                           （跨项目组追问触发焦点隔离重置，不借追问跨组泄密）
  ▼
[M3 clearance_acl_gate] ─────┐  项目组密级（PUBLIC/INTERNAL/CONFIDENTIAL/CORE_WORKPAPER）
[M5 revision_expiry_chain] ──┤  半开授权窗 [grant_start, grant_end) 与修订链环/重叠检测（SQLite WAL）
[M1 workpaper_chunk_indexer] ┘  中英混排/科目代码/全角金额字符级 [start, end) 精确索引
  │
  ▼  (前置裁剪 + 配置/权限/版本指纹缓存失效)
[M4 dual_evidence_retriever]  BM25 词法 + 哈希语义向量 RRF 秩融合（250x 尺度不变）+ IPS 纠偏
  │
  ▼
[M6 citation_span_verifier]   逐句原文偏移核验 + 数值一致性校验 + 温度缩放校准与能量 OOD 拒识
  │
  ▼
[M8 denial_disclosure_adjudicator]  拒答披露口径裁定（明示拦截 vs 统一模糊拒答）+ 合规答复报告
  │                                 + 回查底稿/授权/台账导出三面原文裁剪
  ▼
[M7 audit_rag_journal]        零泄密不变量断言 + SQLite WAL 合规台账落盘（request_id 幂等，
                              同单重试不重复记账）+ 原子 JSON 导出
```

## 快速运行（Python 3.11 零第三方依赖）

### 1. 运行全量单元测试与端到端集成测试

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -p "test_*.py" -v
```

### 2. 运行 CLI 命令

```bash
# 正常多轮核查与修订版本缓存失效演示
PYTHONPATH=src python3 -m audit_rag_vault.cli demo

# 退化与对抗边界测试（修订环、生效窗重叠、越权探测、授权右端点、作废底稿、OOD、250x 缩放、混合 Unicode）
PYTHONPATH=src python3 -m audit_rag_vault.cli degraded

# 执行单条带权限与时间戳校验的底稿核查提问（--request-id 为幂等单号，同单重试不重复记账）
PYTHONPATH=src python3 -m audit_rag_vault.cli query \
  --auditor auditor_lin \
  --engagement ENG-2026-FIN-01 \
  --ts 2026-08-15T10:30:00Z \
  --request-id REQ-2026-0001 \
  --question "请核查科目 1122.01-RMB 华东区应收账款的最新函证余额和坏账计提比例"

# 撤销指定底稿修订版本并查看指纹变更
PYTHONPATH=src python3 -m audit_rag_vault.cli revise --action revoke --revision-id REV-INV-402-V1

# 导出合规核查台账（原子写入 JSON；--requester 控制原文裁剪口径，缺省全裁剪）
PYTHONPATH=src python3 -m audit_rag_vault.cli journal --run-demo-first \
  --requester partner_zhao --ts 2026-08-15T10:30:00 --export ./data/compliance_journal.json

# 读取指定单据的合规答复报告（仅 ENGAGEMENT_PARTNER/COMPLIANCE_ADMIN 等特权角色）
PYTHONPATH=src python3 -m audit_rag_vault.cli report \
  --requester partner_zhao --ts 2026-08-15T10:35:00 --request-id REQ-2026-0001
```

### 3. 启动 HTTP API 服务（本地或 Docker Compose）

```bash
# 本地启动（监听 8000）
PYTHONPATH=src python3 -m audit_rag_vault.api

# Docker Compose 启动（宿主机 18219 映射容器 8000，兼容 Apple Silicon arm64 / amd64）
docker compose up --build -d
curl -s http://127.0.0.1:18219/healthz
curl -s http://127.0.0.1:18219/routes
```

## 主要 HTTP 接口

| 方法 | 路径 | 说明 |
|---|---|---|
| `GET` | `/healthz` | 服务健康与 SQLite WAL 状态检查 |
| `GET` | `/routes` | 枚举已注册 API 路由清单 |
| `GET` | `/api/revisions` | 回查底稿：按请求者活跃授权裁剪原文（无授权仅元数据） |
| `GET` | `/api/grants` | 回查授权：非特权请求者仅见本人授权行 |
| `GET` | `/api/journal` | 回查台账：条目载荷按请求者密级裁剪原文 |
| `POST` | `/api/index/chunk` | M1 原始底稿切片与字符级偏移索引 |
| `POST` | `/api/dialogue/rewrite` | M2 多轮追问指代消解与束搜索改写 |
| `POST` | `/api/acl/grant` | M3 登记项目组密级与半开授权窗 |
| `POST` | `/api/acl/check` | M3 前置密级权限裁剪校验 |
| `POST` | `/api/retrieve` | M4 前置过滤后 BM25 + 向量 RRF 检索 |
| `POST` | `/api/revisions/register` | M5 登记/替代底稿修订（拦截环依赖与窗口重叠） |
| `POST` | `/api/revisions/revoke` | M5 作废底稿修订并触发缓存指纹失效 |
| `POST` | `/api/verify` | M6 逐句引用偏移核验与校准后拒识 |
| `POST` | `/api/query` | 全链路八模块核查问答（`request_id` 幂等记账，拒答按裁定口径返回） |
| `POST` | `/api/journal/export` | M7 原子导出 JSON 合规台账（按请求者裁剪原文） |
| `POST` | `/api/compliance/answer-report` | M8 合规答复报告调取（仅特权角色，否则 403） |
| `POST` | `/api/demo` | 执行正常多轮核查演示 |
| `POST` | `/api/degraded` | 执行全部退化与对抗边界探测 |

## 拒答披露口径裁定（M8）

越权追问高密底稿时，系统按 `configs/audit_rag_policy.json` 的 `disclosure` 策略在两种口径间裁定：

- **明示拦截 `EXPLICIT_INTERCEPT_NOTICE`**：告知触发了密级拦截并给出提权申请通道（便于合法审计师申请提权），代价是旁证该科目存在涉密底稿；不回显科目代码与版本号。
- **统一模糊拒答 `OPAQUE_NO_MATCH`**：对外返回与「无匹配」完全同形的拒答码与文案（按请求者可检索语料镜像空库拒识或校准 OOD 拒识），拦截计数清零，堵死存在性探测。

自适应（`adaptive`，默认）裁定规则：撤权/无授权/跨项目组主体一律模糊；同一审计师越权拒答达 `probe_threshold` 次后强制模糊并标记 `probe_detected`；持有有效授权且角色具提权路径（如 SENIOR_AUDITOR 及以上）时给予明示口径与提权引导。完整裁定（口径、理由码、真实内部拒答码、拦截计数）作为**合规答复报告**持久化于台账，仅特权角色可调取；审计师侧只见口径调整后的对外答复。

## 工程文档

- 契约与数学规格：[docs/SPEC.md](docs/SPEC.md)
- `docs/ARCHITECTURE.md`：子系统边界、关键工程约束与回归测试索引。
