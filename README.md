# PQC 抗量子密码资产治理与迁移评估平台 (PQC Governance Platform)

> **在线只读演示页（GitHub Pages · Apache Fineract 1.16.1 实证看板）**：https://cici0717.github.io/PQC-Governance-Platform/

面向银行与企业级 Java 生态系统的**多项目抗量子密码（Post-Quantum Cryptography, PQC）静态资产发现、依赖图建模、量子风险评估、AI 语义复核与可视化治理平台**。

本平台由前期针对 Apache Fineract `1.16.1` 的纯静态分析原型演进而来，现已全面升级为**通用多项目、前后端分离、数据契约驱动（Schema-First）、支持开源大模型（DeepSeek / Qwen / Ollama）接入**的真实可运行系统。

---

## 一、核心能力一览

1. **多项目管理与异步扫描中心**
   - 支持**导入本机项目目录**或**上传 `.zip` 源码压缩包**（内置 `sample_bank_demo.zip` 样例包，克隆即测）；
   - 覆盖 **Java 生态全栈**：Gradle（含 `dependencies.gradle`）/ Maven 多模块依赖图、Spring Boot、YAML/Properties/K8s/Nginx 配置、Liquibase/SQL 列宽、JKS 只读元数据与 PEM 证书，并显式支持 **国密 SM2/SM3/SM4** 及 **ECDH/ECDSA/Ed25519/X25519**；
   - 后台异步执行全流程扫描流水线，前端实时展示任务状态、进度条与执行日志。
2. **全局态势总览（Portfolio Overview）**
   - 严格对齐 **NIST IR 8547 × 美国 EO 14412 × CycloneDX 1.6 CBOM** 权威分类基线，跨项目汇总 **5 大标准密码原语族**（密钥建立 / 数字签名 / 对称加密 / 杂凑与 MAC / KDF 与随机数）；
   - 分列展示 **JDK 24/25 使能底座就绪度**、**2030 密钥建立线 (HNDL) / 2031 数字签名线密码模块数** 与 **欧盟最高风险档位（HIGH / MEDIUM / LOW）**，点击任意项目直达其深度评估看板。
3. **单项目 5 视图深度可视化看板（01 → 05，100% 数据动态驱动）**
   - **01｜目标系统画像**：全仓文件对账、3 级下钻矩形树图（面积 = 资产数，颜色深浅 = 量子风险热度 + 完整浮层 Tooltip）、架构职责热力图、模块依赖图；
   - **02｜评估流程与规则配置**：对齐 NIST FIPS 203/204/205、NIST IR 8547、ETSI TR 104 016、NCCoE SP 1800-38B、欧盟路线图、SEC PQFIF 与 J.P. Morgan 使能基线；
   - **03｜密码资产与风险总览**：动态生成的 3 条核心研判结论（附带推导依据）、5 大指标串联公式、2026–2035 路线图、图组件排行、算法族与反模式分布；
   - **04｜架构依赖与迁移规划**：全动态布局的 ETSI 三列定向依赖拓扑图（`外部依赖 EXT → 改造单元 GC-01..N → 受影响业务域/约束/底座`）、GC 聚合模块/文件清单与一键跳转；
   - **05｜源码证据与扫描盲区**：精确到 `文件路径:行号` 的 SARIF/CBOM 台账、反模式/列宽约束明细与 6 类待运维补齐的扫描盲区核对表。
4. **开源大模型（DeepSeek / Qwen / Ollama）统一接口与优雅降级**
   - 遵循 OpenAI 兼容协议（`/v1/chat/completions`），支持在界面一键配置 `DeepSeek`、`通义千问 Qwen`、`本地 Ollama` 或自定义接口，并支持一键测试连通性；
   - AI 精准介入 4 个高价值环节：**语义去误报与休眠判定**、**业务域自动归类命名**、**动态研判结论与改造剧本生成**、**报告润色**；
   - **离线/无 Key 兜底**：未配置 API Key 时自动回退到内置确定性规则模板，保障任何环境下均可 100% 跑通出图。
5. **一键报告导出**
   - 支持按项目一键下载 **Markdown 正式评估报告（`.md`）** 与 **独立离线单文件交互看板（`.html`）**，方便直接发送给专家与导师审阅。

---

## 二、目录结构

```text
PQC-Governance-Platform/
├── README.md                          # [本文档] 平台架构、启动指南与 API 说明
├── requirements.txt                   # Python 依赖（FastAPI / Uvicorn / Pydantic / python-multipart）
├── run.py                             # 一键启动入口（默认监听 http://127.0.0.1:8080）
├── backend/
│   ├── __init__.py
│   ├── app.py                         # FastAPI 主应用（REST API + 静态前端托管 + 启动预置导入）
│   ├── schemas.py                     # 统一数据契约（Pydantic v2：Project / Portfolio / 4 Shards / LLMConfig）
│   ├── database.py                    # SQLite 持久化层（项目管理、扫描任务状态、LLM 配置与分片索引）
│   ├── llm_client.py                  # OpenAI 兼容 LLM 客户端（DeepSeek / Qwen / Ollama + 连通测试 + 规则兜底）
│   ├── scanner/
│   │   ├── __init__.py
│   │   ├── java_scanner.py            # 通用 Java/Gradle/Maven/配置/JKS/PEM/SQL 静态扫描与反模式引擎
│   │   ├── graph_and_risk.py          # 动态 ETSI 依赖建图、GC 聚类、三步风险定档与拓扑坐标自动排版
│   │   └── pipeline.py                # 异步扫描编排器（整合静态扫描 + AI 语义增强 + 动态结论生成）
│   ├── report_generator.py            # Markdown 正式报告与单文件离线 HTML 打包器
│   └── seed_fineract.py               # 自动导入已有 Fineract 1.16.1 实证基线作为预置演示项目
├── config/
│   └── pqc_rules_and_playbook.json    # 外置 PQC 评估规则、术语表与默认剧本配置
├── frontend/
│   ├── index.html                     # 平台统一入口（全局总览 + 项目管理 + 模型配置 + 单项目 01~05 视图）
│   ├── styles.css                     # 平台与看板统一样式表
│   ├── present.css                    # 精简演示模式样式覆写
│   └── js/
│       ├── api_client.js              # 后端 REST API 客户端
│       ├── data_adapter.js            # 统一数据适配层（兼容在线 API 模式与单文件离线导出模式）
│       ├── view0_portfolio.js         # 平台视图：全局态势总览
│       ├── view0_projects.js          # 平台视图：项目管理、ZIP/本地导入、实时扫描进度与报告导出
│       ├── view0_settings.js          # 平台视图：DeepSeek / Qwen / Ollama 接口配置与连通测试
│       ├── view1_system.js            # 项目视图 01：目标系统画像（双编码矩形树图、热力图、模块图）
│       ├── view2_rules.js             # 项目视图 02：评估流程、规则配置与术语速查
│       ├── view3_overview.js          # 项目视图 03：动态结论、5 指标公式、路线图与风险分布
│       ├── view4_graph.js             # 项目视图 04：全动态 ETSI 三列拓扑、GC 聚合清单与依赖库
│       └── view5_evidence.js          # 项目视图 05：SARIF/CBOM 行号台账、反模式与扫描盲区
└── storage/                           # 运行时数据目录（自动生成，不污染任何被扫描的目标仓库）
    ├── platform.db                    # SQLite 数据库
    ├── uploads/                       # 上传解压的源码临时副本
    └── artifacts/<project_id>/        # 每个项目的 4 份标准 JSON 分片与导出报告
```

---

## 三、快速启动指南

### 1. 安装依赖（Python 3.10+，无需 Node.js）

```powershell
cd "D:\100Project\Code\PQC-Governance-Platform"
pip install -r requirements.txt
```

### 2. 一键启动服务

- **Windows 双击启动**：直接双击根目录的 `启动平台.bat`（自动检测并安装依赖、启动服务并打开浏览器）；
- **命令行启动**：

```powershell
python -B run.py
```

启动后在浏览器访问：
- **平台 Web 控制台**：`http://127.0.0.1:8080`
- **自动 OpenAPI 接口文档（Swagger UI）**：`http://127.0.0.1:8080/docs`

### 3. 一键部署全功能在线版（前后端完整运行，支持上传 ZIP 扫描与 AI 调用）

本仓库已内置生产级 `Dockerfile`、`render.yaml` 与可移植基线数据包 `seed_data/fineract_1161.json.gz`（启动自动预置 Apache Fineract 1.16.1），并启用 `PUBLIC_DEMO_MODE=1` 保障公网安全（禁用服务器本地目录探测，仅开放 `.zip` 上传扫描）：

- **方式 A：Render.com 一键部署（免费层，推荐）**
  - 直接点击或访问：https://render.com/deploy?repo=https://github.com/Cici0717/PQC-Governance-Platform
  - 使用 GitHub 登录 Render 后点击 **Apply**，等待 2 分钟构建完成即可获得永久公网 HTTPS 地址。
- **方式 B：Hugging Face Spaces 部署（免费 2 核 16G Docker）**
  - 在 Hugging Face 新建一个 **Docker** 类型 Space，直接导入本 GitHub 仓库即可（已默认监听 `7860` 端口）。
- **方式 C：任意云服务器 Docker 一键启动**
  ```bash
  docker build -t pqc-platform .
  docker run -d -p 8080:7860 --name pqc-platform pqc-platform
  ```

---

## 四、主要 REST API 清单

| 方法与路径 | 用途说明 |
| :--- | :--- |
| `GET /api/portfolio` | 获取跨项目全局态势总览（KPI、项目对比矩阵、全局算法分布、最近任务） |
| `GET /api/projects` | 获取全部项目列表与实时扫描状态 |
| `POST /api/projects/local` | 通过本机目录路径新建项目（可选立即触发扫描） |
| `POST /api/projects/upload` | 上传 `.zip` 源码压缩包新建项目（可选立即触发扫描） |
| `POST /api/projects/{id}/scan` | 触发或重新执行异步静态扫描 + AI 语义复核任务 |
| `GET /api/projects/{id}/status` | 轮询项目当前扫描阶段、进度百分比与执行日志 |
| `GET /api/projects/{id}/shards` | 获取该项目完整的 4 份标准化可视化分片数据 |
| `GET /api/projects/{id}/report/markdown` | 下载该项目动态生成的 Markdown 正式评估报告 |
| `GET /api/projects/{id}/report/html` | 下载该项目独立的单文件离线交互看板 HTML |
| `DELETE /api/projects/{id}` | 删除项目及其产出的存储分片 |
| `GET /api/settings/llm` | 读取当前开源大模型配置（API Key 脱敏返回） |
| `PUT /api/settings/llm` | 保存 DeepSeek / Qwen / Ollama / 自定义接口配置 |
| `POST /api/settings/llm/test` | 测试大模型接口连通性 |
