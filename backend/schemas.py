"""
Unified Data Contracts (Schema-First) for PQC Governance Platform.
All frontend visualizations (Portfolio Overview + Project Views 01..05) consume
these standardized structures regardless of the target repository.
"""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


# =====================================================================
# 1. Project Management & Scan Job Schemas
# =====================================================================

ProjectStatus = Literal["IDLE", "SCANNING", "AI_REVIEWING", "COMPLETED", "FAILED"]
SourceType = Literal["local_path", "zip_upload", "seeded_baseline"]


class ProjectCreateLocal(BaseModel):
    name: str = Field(..., min_length=1, max_length=120, description="项目显示名称")
    source_path: str = Field(..., min_length=1, description="本机源码目录绝对路径")
    description: str = Field(default="", max_length=500, description="项目简介（可选）")
    auto_scan: bool = Field(default=True, description="创建后是否立即启动扫描")
    use_ai: bool = Field(default=True, description="是否启用已配置的开源大模型进行语义复核与动态结论生成")


class ScanTriggerRequest(BaseModel):
    use_ai: bool = Field(default=True, description="是否启用 AI 语义复核与结论生成")


class SummaryKPIs(BaseModel):
    total_repo_files: int = 0
    in_graph_assets: int = 0
    prod_java: int = 0
    core_non_java: int = 0
    noise_files: int = 0
    l1_domains: int = 0
    l2_subdomains: int = 0
    gradle_modules: int = 0
    graph_components: int = 0
    p1_high_gcs: int = 0
    total_findings: int = 0
    quantum_vulnerable_findings: int = 0
    total_antipatterns: int = 0
    critical_antipatterns: int = 0
    crypto_libs_total: int = 0
    crypto_libs_prod: int = 0
    graph_nodes: int = 0
    graph_edges: int = 0
    graph_cycles: int = 0
    blind_spots_count: int = 6


class ProjectSummary(BaseModel):
    id: str
    name: str
    description: str = ""
    source_type: SourceType
    source_path: str
    status: ProjectStatus = "IDLE"
    progress_pct: int = 0
    current_stage: str = "等待扫描"
    error_message: Optional[str] = None
    ai_used: bool = False
    ai_model: Optional[str] = None
    kpis: SummaryKPIs = Field(default_factory=SummaryKPIs)
    created_at: str
    updated_at: str


class ProjectStatusResp(BaseModel):
    id: str
    name: str
    status: ProjectStatus
    progress_pct: int
    current_stage: str
    error_message: Optional[str] = None
    logs: List[str] = Field(default_factory=list)
    updated_at: str


# =====================================================================
# 2. Portfolio (Cross-Project Global Overview) Schema
# =====================================================================

class PortfolioProjectCard(BaseModel):
    id: str
    name: str
    source_type: SourceType
    status: ProjectStatus
    jdk_version: str = "Unknown"
    jdk_ready: bool = False
    in_graph_assets: int = 0
    graph_components: int = 0
    p1_high_gcs: int = 0
    kem_2030_gcs: int = 0
    sig_2031_gcs: int = 0
    eu_highest_tier: str = "LOW"
    total_findings: int = 0
    quantum_vulnerable_findings: int = 0
    total_antipatterns: int = 0
    critical_antipatterns: int = 0
    updated_at: str


class AlgoStatItem(BaseModel):
    family: str
    total: int
    qv: int
    classic: int


class PortfolioOverview(BaseModel):
    total_projects: int = 0
    completed_projects: int = 0
    scanning_projects: int = 0
    jdk_ready_projects: int = 0
    total_in_graph_assets: int = 0
    total_findings: int = 0
    total_quantum_vulnerable: int = 0
    total_p1_components: int = 0
    total_kem_2030_gcs: int = 0
    total_sig_2031_gcs: int = 0
    total_antipatterns: int = 0
    total_critical_antipatterns: int = 0
    projects: List[PortfolioProjectCard] = Field(default_factory=list)
    global_algo_stats: List[AlgoStatItem] = Field(default_factory=list)
    recent_activities: List[Dict[str, Any]] = Field(default_factory=list)


# =====================================================================
# 3. Dynamic Conclusions & Topology Graph Schemas (Views 03 & 04)
# =====================================================================

class ExecutiveConclusion(BaseModel):
    title: str
    tone: Literal["green", "blue", "amber", "red"] = "blue"
    body: str
    evidence_chain: str
    generated_by: Literal["llm", "rule_engine"] = "rule_engine"


class TopologyNode(BaseModel):
    id: str
    x: float
    y: float
    w: float
    h: float
    label: str
    type: Literal["ext", "high", "med", "dom", "db", "jdk"]
    gcs: List[str] = Field(default_factory=list)


class TopologyEdge(BaseModel):
    source: str
    target: str
    edge_type: Literal["TRUST", "SERVICE", "DATA", "ATTR"]


class ProjectShardsBundle(BaseModel):
    project: ProjectSummary
    system_profile: Dict[str, Any]
    crypto_evidence: Dict[str, Any]
    dependency_risk: Dict[str, Any]
    rules_config: Dict[str, Any]


# =====================================================================
# 4. Open-Source LLM Provider Configuration (Qwen / DeepSeek / Ollama)
# =====================================================================

LLMProviderPreset = Literal["deepseek", "qwen", "ollama", "custom"]


class LLMConfigIn(BaseModel):
    provider: LLMProviderPreset = "deepseek"
    base_url: str = "https://api.deepseek.com/v1"
    api_key: str = ""
    model_name: str = "deepseek-chat"
    enabled: bool = False
    temperature: float = Field(default=0.2, ge=0.0, le=1.0)
    timeout_sec: int = Field(default=30, ge=5, le=180)


class LLMConfigOut(BaseModel):
    provider: LLMProviderPreset = "deepseek"
    base_url: str = "https://api.deepseek.com/v1"
    api_key_masked: str = ""
    has_api_key: bool = False
    model_name: str = "deepseek-chat"
    enabled: bool = False
    temperature: float = 0.2
    timeout_sec: int = 30


class LLMTestRequest(BaseModel):
    provider: LLMProviderPreset = "deepseek"
    base_url: str
    api_key: str = ""
    model_name: str
    timeout_sec: int = 20


class LLMTestResp(BaseModel):
    ok: bool
    latency_ms: int = 0
    reply_preview: str = ""
    error: Optional[str] = None
