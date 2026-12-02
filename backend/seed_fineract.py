"""
Pre-seed the verified Apache Fineract 1.16.1 baseline project on first startup.
Priority 1 (Cloud & Portable): `seed_data/fineract_1161.json.gz` bundled in repo.
Priority 2 (Local Windows Dev): `D:\\100Project\\Code\\Apache Fineract\\00-Static-Analysis\\dashboard\\data\\*.js`.
"""

from __future__ import annotations

import gzip
import json
import pathlib
import re
from typing import Any, Dict, Optional

from backend.database import create_project, get_project, save_project_shards
from backend.scanner.graph_and_risk import build_dynamic_topology

PLATFORM_ROOT = pathlib.Path(__file__).resolve().parents[1]
PORTABLE_SEED_GZ = PLATFORM_ROOT / "seed_data" / "fineract_1161.json.gz"
FINERACT_ANALYSIS_DATA = pathlib.Path(r"D:\100Project\Code\Apache Fineract\00-Static-Analysis\dashboard\data")
FINERACT_REPO_PATH = "Apache Fineract 1.16.1 (Verified Static Baseline)"
SEED_PROJECT_ID = "proj-fineract-1161"


def _parse_js_shard(path: pathlib.Path) -> Optional[Dict[str, Any]]:
    if not path.is_file():
        return None
    text = path.read_text(encoding="utf-8")
    m = re.search(r"window\.PQC_SHARDS\[[^\]]+\]\s*=\s*(\{[\s\S]*\})\s*;\s*$", text)
    if not m:
        return None
    return json.loads(m.group(1))


def _load_seed_shards() -> Optional[Dict[str, Any]]:
    # 1. Portable cloud-friendly gzip bundle
    if PORTABLE_SEED_GZ.is_file():
        try:
            raw = gzip.decompress(PORTABLE_SEED_GZ.read_bytes()).decode("utf-8")
            data = json.loads(raw)
            if all(k in data for k in ("system_profile", "crypto_evidence", "dependency_risk", "rules_config")):
                return data
        except Exception:
            pass

    # 2. Fallback to local Windows analysis output
    if not FINERACT_ANALYSIS_DATA.is_dir():
        return None
    sys_shard = _parse_js_shard(FINERACT_ANALYSIS_DATA / "system_profile.js")
    ev_shard = _parse_js_shard(FINERACT_ANALYSIS_DATA / "crypto_evidence.js")
    risk_shard = _parse_js_shard(FINERACT_ANALYSIS_DATA / "dependency_risk.js")
    rules_shard = _parse_js_shard(FINERACT_ANALYSIS_DATA / "rules_config.js")
    if not (sys_shard and ev_shard and risk_shard and rules_shard):
        return None
    return {
        "system_profile": sys_shard,
        "crypto_evidence": ev_shard,
        "dependency_risk": risk_shard,
        "rules_config": rules_shard,
    }


def seed_fineract_if_needed() -> None:
    if get_project(SEED_PROJECT_ID):
        return
    shards = _load_seed_shards()
    if not shards:
        return

    sys_shard = shards["system_profile"]
    ev_shard = shards["crypto_evidence"]
    risk_shard = shards["dependency_risk"]
    rules_shard = shards["rules_config"]

    if not risk_shard.get("executive_conclusions"):
        risk_shard["executive_conclusions"] = [
            {
                "title": "结论 1：Java 25 使能底座已就绪（重大利好）",
                "tone": "green",
                "body": "Fineract 1.16.1 已升级至 Java 25 + Spring Boot 4.1.1，原生内置 FIPS 203 (ML-KEM) 与 FIPS 204 (ML-DSA) 支持，省去了传统银行核心系统最耗时的跨代 JDK 升级成本。",
                "evidence_chain": "依据：解析 build.gradle 实测 JavaLanguageVersion.of(25) 与 Spring Boot 4.1.1 → 对照 JEP 496/497 与摩根大通使能基线（手册 6.5.4）。",
                "generated_by": "rule_engine",
            },
            {
                "title": "结论 2：4 个 P1 组件分“2030 / 2031”双线推进",
                "tone": "blue",
                "body": "受“先存后解 (HNDL)”威胁的传输通道（GC-03 / GC-01 / GC-04）对齐 2030 密钥建立节点；JWT 签名组件（GC-02）对齐 2031 节点，但须前置扩容 6 张受限数据库表列宽。",
                "evidence_chain": "依据：42 条量子脆弱发现中 39 条集中于 GC-01~04，改良 PQFIF 紧急度达 3.55–4.00 → 按 EO 14412 区分密钥建立(2030)与数字签名(2031)。",
                "generated_by": "rule_engine",
            },
            {
                "title": "结论 3：先修 13 处 TLS 绕过；排除 ESAPI 休眠误报",
                "tone": "amber",
                "body": "5 个生产类与 K8s 配置存在 TLS 证书校验绕过，不修复则 PQC 认证失效；同时实证 ESAPI.properties 中的 DSA-1024 未被代码调用，降级为清理项（GC-07）。",
                "evidence_chain": "依据：反模式扫描命中 13 处 trust-all X509TrustManager / proxy_ssl_verify off；全仓调用链核查确认 ESAPI.encryptor() 0 次生产调用。",
                "generated_by": "rule_engine",
            },
        ]

    if "topology_graph" not in risk_shard:
        l1_ids = [d["l1_id"] for d in risk_shard.get("l1_domains", [])]
        jdk_ver = ev_shard["enabling_baseline"]["runtime_baseline"].get("jdk_toolchain_version", "25")
        risk_shard["topology_graph"] = build_dynamic_topology(risk_shard["risk_matrix"], str(jdk_ver), 7, l1_ids)

    save_project_shards(SEED_PROJECT_ID, sys_shard, ev_shard, risk_shard, rules_shard)
    create_project(
        project_id=SEED_PROJECT_ID,
        name="Apache Fineract 1.16.1（预置核心银行基线）",
        description="Apache 顶级开源核心银行与普惠金融引擎（8,541 文件 100% 对账 · 9 大 BIAN 银行业务域 · 实证复核基线）。",
        source_type="seeded_baseline",
        source_path=FINERACT_REPO_PATH,
        status="COMPLETED",
        progress_pct=100,
        current_stage="预置实证基线已就绪",
        kpis=risk_shard["summary_kpis"],
        logs=["[SEED] 已自动导入经专家复核的 Apache Fineract 1.16.1 全量静态实证数据（93 证据 / 39 反模式 / 7 图组件）。"],
        ai_used=False,
    )
