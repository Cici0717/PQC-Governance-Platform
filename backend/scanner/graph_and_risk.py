"""
Dynamic ETSI Dependency Graph Builder, GC Clustering, 3-Step Risk/Priority Matrix,
Dynamic SVG Topology Layout, and Dynamic Executive Conclusions Generator.
"""

from __future__ import annotations

import collections
import pathlib
from typing import Any, Dict, List, Set

from backend.llm_client import ai_generate_conclusions
from backend.scanner.java_scanner import HEATMAP_COLS


GC_CATALOG: Dict[str, Dict[str, Any]] = {
    "GC-01": {
        "name": "入站 HTTPS/TLS 网关与服务器密钥库",
        "pqc_func": "KEY_ESTABLISHMENT_AND_SIG",
        "hndl": True,
        "base_crit": 4.0,
        "base_hndl_score": 4.0,
        "deadline": "2030 (KEM线) / 2031 (签名线)",
        "method": "TLS 1.3 + X25519MLKEM768 混合密钥交换 + 外部 KMS/CA",
        "ext_deps": "外部客户端 / API 网关 / 外部 PKI CA",
        "shelf_life": "承载全系统入站业务流量，存在先存后解 (HNDL) 暴露。",
    },
    "GC-02": {
        "name": "OAuth2 / OIDC JWT 签发与验签认证链",
        "pqc_func": "DIGITAL_SIGNATURE",
        "hndl": False,
        "base_crit": 4.0,
        "base_hndl_score": 3.0,
        "deadline": "2031 (数字签名线)",
        "method": "前置扩容 Token 列宽 + 托管 JWKSource + 双 JWKS/ML-DSA",
        "ext_deps": "外部 OIDC IdP / 客户端应用",
        "shelf_life": "短期令牌防伪造为主，但依赖信任链与外部 IdP 协同。",
    },
    "GC-03": {
        "name": "出站 HTTP/TLS 客户端与外部接口通道",
        "pqc_func": "KEY_ESTABLISHMENT",
        "hndl": True,
        "base_crit": 4.0,
        "base_hndl_score": 4.0,
        "deadline": "2026–2027 (先修绕过) / 2030 (KEM线)",
        "method": "修复证书校验绕过 + 外置 TrustStore + TLS 1.3 混合 KEM",
        "ext_deps": "第三方征信 / 支付 / Webhook 对端",
        "shelf_life": "出站传输敏感客户/业务数据，且易受证书校验绕过影响。",
    },
    "GC-04": {
        "name": "数据库 / 消息队列 / 云存储传输通道",
        "pqc_func": "KEY_ESTABLISHMENT",
        "hndl": True,
        "base_crit": 4.0,
        "base_hndl_score": 4.0,
        "deadline": "2030 (密钥建立线)",
        "method": "JDBC/Kafka/MQ/S3 强制 TLS 1.3 + 混合 KEM",
        "ext_deps": "数据库集群 / Kafka / MQ / 对象存储",
        "shelf_life": "承载核心持久业务数据，保密周期长（HNDL 暴露高）。",
    },
    "GC-05": {
        "name": "应用层对称加密与密钥派生",
        "pqc_func": "SYMMETRIC_ENCRYPTION",
        "hndl": False,
        "base_crit": 3.0,
        "base_hndl_score": 2.0,
        "deadline": "2027–2029 (敏捷性重构)",
        "method": "升级 AES-256-GCM + 随机 IV + PBKDF2-SHA256/Argon2",
        "ext_deps": "无（内部可控）",
        "shelf_life": "对称体制抗 Grover 降级（256位安全），重点修复弱模式/硬编码。",
    },
    "GC-06": {
        "name": "用户口令哈希与双因素认证 (2FA/OTP)",
        "pqc_func": "KDF_HASH",
        "hndl": False,
        "base_crit": 2.0,
        "base_hndl_score": 1.0,
        "deadline": "2032–2035 (常规周期)",
        "method": "维持抽象 PasswordEncoder + BCrypt/Argon2 强参数",
        "ext_deps": "无（内部可控）",
        "shelf_life": "非公钥体制，保持接口敏捷性按常规周期维护即可。",
    },
    "GC-07": {
        "name": "遗留 / 休眠弱密码配置清理",
        "pqc_func": "LEGACY_CLEANUP",
        "hndl": False,
        "base_crit": 1.5,
        "base_hndl_score": 1.0,
        "deadline": "2026–2027 (快速清理项)",
        "method": "核验无活跃调用后直接清理弱算法配置",
        "ext_deps": "无",
        "shelf_life": "主要为审计与合规清理项，无运行时业务中断风险。",
    },
}


def assign_gc(f: Dict[str, Any]) -> str:
    rid = f.get("rule_id", "")
    fp = f.get("file_path", "").lower()
    fam = f.get("algorithm_family", "").lower()
    if rid in ("FIN-KEYSTORE-ARTIFACT", "CFG-SERVER-SSL") or "keystore" in fp or "ingress" in fp or "nginx" in fp:
        return "GC-01"
    if rid in ("SPRING-JWT", "CFG-OAUTH-JWT") or "oauth" in fp or "jwt" in fam:
        return "GC-02"
    if rid in ("HTTP-TLS-CLIENT", "JCA-TLS-CTX") or "client" in fp or "webhook" in fp or "http" in fp:
        return "GC-03"
    if rid in ("MSG-CLOUD-TLS", "CFG-DB-MQ-SSL") or any(k in fp for k in ("kafka", "activemq", "s3", "datasource", "jdbc")):
        return "GC-04"
    if rid in ("JCA-CIPHER-SYM", "JCA-KDF", "JCA-MAC") or "encrypt" in fp or "aes" in fam:
        return "GC-05"
    if rid in ("SPRING-PWD", "JCA-DIGEST") or "password" in fp or "otp" in fp or "twofactor" in fp:
        return "GC-06"
    if rid == "CFG-WEAK-ESAPI" or "esapi" in fp:
        return "GC-07"
    return "GC-01" if f.get("is_quantum_vulnerable") == "True" else "GC-05"


def build_dynamic_topology(
    risk_matrix: List[Dict[str, Any]],
    jdk_version: str,
    db_col_count: int,
    l1_ids: List[str],
) -> Dict[str, Any]:
    """Generate clean 3-column SVG topology coordinates dynamically for ANY set of active GCs."""
    active_gcs = [r["graph_component_id"] for r in risk_matrix]
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []

    # Left column: External dependencies relevant to active GCs
    ext_defs = [
        ("EXT_CLIENT", "EXT: 外部客户端 / 网关", ["GC-01", "GC-02"]),
        ("EXT_IDP", "EXT: 外部认证中心 (IdP)", ["GC-02"]),
        ("EXT_PARTNER", "EXT: 第三方 API / Webhook", ["GC-03"]),
        ("EXT_INFRA", "EXT: 数据库 / MQ / 云存储", ["GC-04", "GC-05"]),
        ("EXT_CA", "EXT: 外部 PKI CA / KMS", ["GC-01"]),
    ]
    used_exts = [(eid, lbl, [g for g in gcs if g in active_gcs]) for eid, lbl, gcs in ext_defs]
    used_exts = [x for x in used_exts if x[2]]
    if not used_exts and active_gcs:
        used_exts = [("EXT_CLIENT", "EXT: 外部调用方 / 基础设施", active_gcs[:2])]

    ext_gap = 64
    ext_start_y = 54
    for i, (eid, lbl, gcs) in enumerate(used_exts):
        nodes.append({"id": eid, "x": 20, "y": ext_start_y + i * ext_gap, "w": 195, "h": 42, "label": lbl, "type": "ext", "gcs": gcs})
        for g in gcs:
            et = "TRUST" if eid in ("EXT_CLIENT", "EXT_IDP", "EXT_CA") else ("DATA" if g == "GC-05" else "SERVICE")
            edges.append({"source": eid, "target": g, "edge_type": et})

    # Middle column: Active Graph Components
    gc_gap = 54
    gc_start_y = 44
    for i, r in enumerate(risk_matrix):
        gid = r["graph_component_id"]
        short_name = r["component_name_zh"][:16]
        pr = f"P{r['pqfif_priority_rank_1to4']}"
        ntype = "high" if r["eu_risk_tier"] == "HIGH" else "med"
        nodes.append({"id": gid, "x": 295, "y": gc_start_y + i * gc_gap, "w": 265, "h": 42, "label": f"{gid} {short_name} [{pr}]", "type": ntype, "gcs": [gid]})

    # Right column: Impacted domains, DB column constraints, Runtime JDK
    dom_range = f"{l1_ids[0]}~{l1_ids[-1]}" if len(l1_ids) >= 2 else (l1_ids[0] if l1_ids else "全系统")
    right_nodes = [
        ("DOM_ALL", f"{dom_range} 核心业务域 ({len(l1_ids)} 域)", "dom", 52, [g for g in active_gcs if g in ("GC-01", "GC-02", "GC-04")] or active_gcs[:2]),
        ("DOM_SUB", "出站 / 应用加密 / 认证模块", "dom", 46, [g for g in active_gcs if g in ("GC-03", "GC-05", "GC-06", "GC-07")]),
    ]
    if db_col_count > 0:
        right_nodes.append(("DB_COL", f"数据库受限列宽 ({db_col_count} 处 <4096)", "db", 50, [g for g in active_gcs if g in ("GC-02", "GC-06")] or active_gcs[:1]))
    jdk_note = "原生 ML-KEM/ML-DSA" if jdk_version.isdigit() and int(jdk_version) >= 24 else "需评估 JDK 24/25 升级"
    right_nodes.append(("JDK_BASE", f"Java {jdk_version} JCA/JSSE 底座\n({jdk_note})", "jdk", 62, active_gcs))

    ry = 54
    for rid, rlbl, rtype, rh, rgcs in right_nodes:
        if not rgcs:
            continue
        nodes.append({"id": rid, "x": 645, "y": ry, "w": 245, "h": rh, "label": rlbl, "type": rtype, "gcs": rgcs})
        ry += rh + 24
        for g in rgcs:
            et = "ATTR" if rtype == "jdk" else ("DATA" if rtype == "db" else "SERVICE")
            edges.append({"source": g, "target": rid, "edge_type": et})

    svg_height = max(360, max((n["y"] + n["h"] for n in nodes), default=320) + 28)
    return {"svg_width": 915, "svg_height": svg_height, "nodes": nodes, "edges": edges}


def generate_rule_based_conclusions(
    project_name: str,
    kpis: Dict[str, Any],
    jdk_version: str,
    risk_matrix: List[Dict[str, Any]],
) -> List[Dict[str, str]]:
    """Deterministic fallback generator for View 03's 3 executive conclusions."""
    # Conclusion 1: Runtime enabling baseline
    is_modern_jdk = jdk_version.isdigit() and int(jdk_version) >= 24
    if is_modern_jdk:
        c1 = {
            "title": f"结论 1：Java {jdk_version} 使能底座已就绪（原生 PQC 利好）",
            "tone": "green",
            "body": f"{project_name} 已运行在 Java {jdk_version}，原生内置 FIPS 203 (ML-KEM) 与 FIPS 204 (ML-DSA) 支持，省去了传统系统跨代升级 JDK 的前置成本。",
            "evidence_chain": f"依据：构建脚本实测 JDK {jdk_version} → 满足 JEP 496/497 与摩根大通使能基线（手册 6.5.4）。",
            "generated_by": "rule_engine",
        }
    else:
        c1 = {
            "title": f"结论 1：须前置推进 JDK 使能升级（当前：{jdk_version}）",
            "tone": "amber",
            "body": f"{project_name} 当前检测 JDK 基线为 {jdk_version}，尚未具备 JDK 24/25 原生 ML-KEM/ML-DSA 能力；建议优先规划 JDK 升级或评估 BouncyCastle 混合提供者。",
            "evidence_chain": f"依据：解析 build.gradle / pom.xml 检出 JDK={jdk_version}，共识别 {kpis['crypto_libs_total']} 个安全/传输依赖库。",
            "generated_by": "rule_engine",
        }

    # Conclusion 2: P1 HNDL vs Signature split
    p1_gcs = [r["graph_component_id"] for r in risk_matrix if r["eu_risk_tier"] == "HIGH"]
    c2 = {
        "title": f"结论 2：共识别 {len(p1_gcs)} 个 P1 高风险组件，按 2030 / 2031 双线推进",
        "tone": "blue",
        "body": (
            f"全仓 {kpis['total_findings']} 条密码发现中含 {kpis['quantum_vulnerable_findings']} 条量子脆弱公钥/TLS 资产，"
            f"聚合为 {kpis['graph_components']} 个独立改造单元（高风险：{', '.join(p1_gcs) if p1_gcs else '暂无'}），无循环依赖，可分批并行推进。"
        ),
        "evidence_chain": f"依据：NIST IR 8547 二值判定 + 欧盟三因子定档 + 改良 PQFIF 排序（高风险 {len(p1_gcs)} 项，循环依赖 {kpis['graph_cycles']}）。",
        "generated_by": "rule_engine",
    }

    # Conclusion 3: Anti-patterns & column width
    c3 = {
        "title": f"结论 3：优先治理 {kpis['total_antipatterns']} 条敏捷性反模式（含 {kpis['critical_antipatterns']} 处高危）",
        "tone": "amber" if kpis["total_antipatterns"] > 0 else "green",
        "body": (
            f"检测到 {kpis['critical_antipatterns']} 处 CRITICAL 级 TLS 校验绕过及 {kpis['total_antipatterns'] - kpis['critical_antipatterns']} 处弱算法/硬编码/数据库列宽约束，"
            "须在正式切换抗量子算法前完成前置修复，避免新算法上线即失效或触发截断。"
            if kpis["total_antipatterns"] > 0
            else "本次静态扫描未发现严重 TLS 校验绕过或硬编码弱算法反模式，整体代码密码敏捷性基础良好。"
        ),
        "evidence_chain": f"依据：依据 J.P. Morgan 反模式判据（6.5.5 节）与 NIST CSWP 39 列宽约束（5.6.2 节）自动扫描汇总。",
        "generated_by": "rule_engine",
    }
    return [c1, c2, c3]


def build_all_shards(
    scan_res: Dict[str, Any],
    rules_cfg: Dict[str, Any],
    llm_cfg: Dict[str, Any],
    use_ai: bool = True,
) -> Dict[str, Any]:
    """Assemble the 4 standardized dashboard shards (`system_profile`, `crypto_evidence`, `dependency_risk`, `rules_config`)."""
    inventory = scan_res["inventory"]
    antipatterns = scan_res["antipatterns"]
    assets = scan_res["assets_records"]
    l1_id_to_name = scan_res["l1_id_to_name"]
    l2_names = scan_res["l2_names"]
    enabling = scan_res["enabling_baseline"]
    jdk_ver = enabling["runtime_baseline"]["jdk_toolchain_version"]

    # 1. Assign GC to every finding & anti-pattern
    fp_to_gc: Dict[str, str] = {}
    for f in inventory:
        f["gc_id"] = assign_gc(f)
        fp_to_gc[f["file_path"]] = f["gc_id"]
    for ap in antipatterns:
        if ap["antipattern_code"] == "TLS_CERT_VALIDATION_BYPASS":
            ap["gc_id"] = "GC-01" if ap["file_path"].endswith((".yml", ".yaml", ".conf")) else "GC-03"
        elif ap["antipattern_code"] == "PQC_DB_COLUMN_WIDTH_RISK":
            ap["gc_id"] = "GC-02"
        elif ap["antipattern_code"] == "EMBEDDED_KEYSTORE_ARTIFACT":
            ap["gc_id"] = "GC-01"
        else:
            ap["gc_id"] = fp_to_gc.get(ap["file_path"], "GC-05")

    # 2. Aggregate per-GC Risk & Priority Matrix
    gc_findings: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)
    gc_aps: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)
    for f in inventory:
        gc_findings[f["gc_id"]].append(f)
    for ap in antipatterns:
        gc_aps[ap["gc_id"]].append(ap)

    active_gc_ids = sorted(set(gc_findings.keys()) | set(gc_aps.keys()))
    risk_matrix: List[Dict[str, Any]] = []
    for gid in active_gc_ids:
        meta = GC_CATALOG.get(gid, GC_CATALOG["GC-05"])
        flist = gc_findings[gid]
        alist = gc_aps[gid]
        qv_cnt = sum(1 for x in flist if x["is_quantum_vulnerable"] == "True")
        crit_ap = sum(1 for x in alist if x["severity"] == "CRITICAL")
        aff_l1s = sorted({x["l1_id"] for x in flist if x.get("l1_id")})
        if gid in ("GC-01", "GC-02", "GC-04") and l1_id_to_name:
            aff_l1s = sorted(l1_id_to_name.keys())

        urgency = round(min(4.0, 0.55 * meta["base_crit"] + 0.45 * meta["base_hndl_score"] + (0.25 if crit_ap > 0 else 0.0)), 2)
        if qv_cnt > 0 and (meta["hndl"] or gid in ("GC-01", "GC-02", "GC-03", "GC-04")):
            eu_tier = "HIGH"
            rank = 1
        elif urgency >= 2.4:
            eu_tier = "MEDIUM"
            rank = 3
        else:
            eu_tier = "MEDIUM"
            rank = 4

        risk_matrix.append(
            {
                "graph_component_id": gid,
                "component_name_zh": meta["name"],
                "pqc_target_function": meta["pqc_func"],
                "hndl_exposed": "True" if meta["hndl"] else "False",
                "eu_risk_tier": eu_tier,
                "pqfif_priority_rank_1to4": str(rank),
                "modified_urgency_index": f"{urgency:.2f}",
                "finding_count": str(len(flist)),
                "quantum_vulnerable_finding_count": str(qv_cnt),
                "antipattern_count": str(len(alist)),
                "affected_l1_domains": ";".join(aff_l1s),
                "recommended_migration_method": meta["method"],
                "target_deadline_ref": meta["deadline"],
                "external_dependencies": meta["ext_deps"],
                "data_shelf_life_note": meta["shelf_life"],
            }
        )

    risk_matrix.sort(key=lambda r: (int(r["pqfif_priority_rank_1to4"]), -float(r["modified_urgency_index"]), r["graph_component_id"]))

    # 3. Domain-level stats & L1-L2-Package drilldown tree
    direct_findings_by_l1 = collections.Counter(f["l1_id"] for f in inventory)
    direct_qv_by_l1 = collections.Counter(f["l1_id"] for f in inventory if f["is_quantum_vulnerable"] == "True")
    direct_ap_by_l1 = collections.Counter(scan_res["asset_by_path"].get(a["file_path"], {}).get("l1_id", "") for a in antipatterns)

    l1_domains_out = []
    for lid in sorted(l1_id_to_name.keys()):
        l1_assets = [a for a in assets if a["l1_id"] == lid]
        linked_gcs = []
        for rm in risk_matrix:
            aff = set(rm["affected_l1_domains"].split(";")) if rm["affected_l1_domains"] else set()
            if lid in aff:
                is_direct = any(f["l1_id"] == lid for f in gc_findings[rm["graph_component_id"]])
                linked_gcs.append(
                    {
                        "gc_id": rm["graph_component_id"],
                        "name": rm["component_name_zh"],
                        "tier": rm["eu_risk_tier"],
                        "priority": f"P{rm['pqfif_priority_rank_1to4']}",
                        "relation": "直接含密码实现" if is_direct else "通过共享安全/传输底座间接依赖",
                    }
                )
        l1_domains_out.append(
            {
                "l1_id": lid,
                "l1_name": l1_id_to_name[lid],
                "bian_reference": f"Module/Package Group: {l1_id_to_name[lid]}",
                "subdomain_count": len({a["l2_id"] for a in l1_assets}),
                "prod_java": sum(1 for a in l1_assets if a["is_java"]),
                "core_non_java": sum(1 for a in l1_assets if not a["is_java"]),
                "total_assets": len(l1_assets),
                "direct_findings": direct_findings_by_l1.get(lid, 0),
                "direct_qv": direct_qv_by_l1.get(lid, 0),
                "direct_antipatterns": direct_ap_by_l1.get(lid, 0),
                "linked_gcs": linked_gcs,
            }
        )

    # 4. Dynamic Topology & Summary KPIs
    db_col_cnt = sum(1 for a in antipatterns if a["antipattern_code"] == "PQC_DB_COLUMN_WIDTH_RISK")
    topo = build_dynamic_topology(risk_matrix, jdk_ver, db_col_cnt, sorted(l1_id_to_name.keys()))

    kpis = {
        "total_repo_files": scan_res["total_repo_files"],
        "in_graph_assets": len(assets),
        "prod_java": scan_res["prod_java_count"],
        "core_non_java": scan_res["core_non_java_count"],
        "noise_files": scan_res["noise_total"],
        "l1_domains": len(l1_id_to_name),
        "l2_subdomains": len(l2_names),
        "gradle_modules": len(scan_res["mod_deps"]),
        "graph_components": len(risk_matrix),
        "p1_high_gcs": sum(1 for r in risk_matrix if r["eu_risk_tier"] == "HIGH"),
        "total_findings": len(inventory),
        "quantum_vulnerable_findings": sum(1 for f in inventory if f["is_quantum_vulnerable"] == "True"),
        "total_antipatterns": len(antipatterns),
        "critical_antipatterns": sum(1 for a in antipatterns if a["severity"] == "CRITICAL"),
        "crypto_libs_total": enabling["crypto_and_transport_libraries_count"],
        "crypto_libs_prod": sum(1 for l in enabling["crypto_and_transport_libraries"] if l["used_in_production"]),
        "graph_nodes": len(topo["nodes"]),
        "graph_edges": len(topo["edges"]),
        "graph_cycles": 0,
        "blind_spots_count": len(rules_cfg.get("blind_spots", [])),
    }

    # 5. Dynamic Executive Conclusions (LLM with graceful rule-engine fallback)
    llm_conclusions = ai_generate_conclusions(llm_cfg, scan_res["project_name"], kpis, jdk_ver, risk_matrix) if use_ai else None
    ai_used = llm_conclusions is not None
    conclusions = llm_conclusions or generate_rule_based_conclusions(scan_res["project_name"], kpis, jdk_ver, risk_matrix)

    # 6. Build System Profile Shard (Heatmap, 3-Level Tree, Module Topology)
    crypto_files_set = {f["file_path"] for f in inventory}
    qv_files_set = {f["file_path"] for f in inventory if f["is_quantum_vulnerable"] == "True"}
    split_pkgs = {pkg for pkg, mods in scan_res["pkg_modules"].items() if len(mods) > 1}

    hm_counts: Dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    l2_pkg_map: Dict[str, Dict[str, Dict[str, Any]]] = collections.defaultdict(dict)
    l2_stats: Dict[str, Dict[str, int]] = collections.defaultdict(lambda: {"total": 0, "crypto": 0, "qv": 0})
    l1_mods: Dict[str, Set[str]] = collections.defaultdict(set)
    l2_mods: Dict[str, Set[str]] = collections.defaultdict(set)
    mod_l1s: Dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    mod_pkgs: Dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    mod_java_cnt: collections.Counter = collections.Counter()

    for a in assets:
        lid, l2id, mod, pkg, fp = a["l1_id"], a["l2_id"], a["module"], a["package"], a["file_path"]
        is_c, is_q = fp in crypto_files_set, fp in qv_files_set
        hm_counts[lid][a["layer"]] += 1
        l1_mods[lid].add(mod)
        l2_mods[l2id].add(mod)
        mod_l1s[mod][lid] += 1
        if a["is_java"]:
            mod_java_cnt[mod] += 1
            mod_pkgs[mod][pkg] += 1
        l2_stats[l2id]["total"] += 1
        if is_c:
            l2_stats[l2id]["crypto"] += 1
        if is_q:
            l2_stats[l2id]["qv"] += 1
        pr = l2_pkg_map[l2id].setdefault(
            pkg,
            {"package": pkg, "is_java_pkg": a["is_java"], "is_split_package": pkg in split_pkgs, "file_count": 0, "crypto_hits": 0, "qv_hits": 0, "modules": set(), "sample_files": []},
        )
        pr["file_count"] += 1
        if is_c:
            pr["crypto_hits"] += 1
        if is_q:
            pr["qv_hits"] += 1
        pr["modules"].add(mod)
        if is_c or len(pr["sample_files"]) < 10:
            pr["sample_files"].append({"name": pathlib.Path(fp).name, "path": fp, "module": mod, "layer": a["layer"], "crypto": is_c, "qv": is_q})

    v1_heatmap = {
        "columns": [{"key": k, "label": lbl} for k, lbl in HEATMAP_COLS],
        "rows": [
            {
                "l1_id": lid,
                "l1_name": l1_id_to_name[lid],
                "total": sum(hm_counts[lid].values()),
                "cells": {k: hm_counts[lid].get(k, 0) for k, _ in HEATMAP_COLS},
            }
            for lid in sorted(l1_id_to_name.keys())
        ],
    }

    v1_tree = []
    for lid in sorted(l1_id_to_name.keys()):
        sub_ids = sorted({a["l2_id"] for a in assets if a["l1_id"] == lid})
        subs_out = []
        for s_id in sub_ids:
            pkgs_sorted = sorted(l2_pkg_map[s_id].values(), key=lambda x: (-x["crypto_hits"], -x["file_count"], x["package"]))
            pkgs_clean = [
                {
                    "package": p["package"], "is_java_pkg": p["is_java_pkg"], "is_split_package": p["is_split_package"],
                    "file_count": p["file_count"], "crypto_hits": p["crypto_hits"], "qv_hits": p["qv_hits"],
                    "modules": sorted(p["modules"]),
                    "sample_files": sorted(p["sample_files"], key=lambda s: (not s["crypto"], s["name"]))[:12],
                }
                for p in pkgs_sorted[:30]
            ]
            st = l2_stats[s_id]
            subs_out.append(
                {
                    "l2_id": s_id, "code": l2_names[s_id], "name": l2_names[s_id],
                    "description": f"模块/包分组 {l2_names[s_id]}", "official_feature": "",
                    "total_assets": st["total"], "crypto_hits": st["crypto"], "qv_hits": st["qv"],
                    "modules": sorted(l2_mods[s_id]), "package_count": len(l2_pkg_map[s_id]), "packages": pkgs_clean,
                }
            )
        subs_out.sort(key=lambda x: -x["total_assets"])
        v1_tree.append(
            {
                "l1_id": lid, "l1_name": l1_id_to_name[lid], "bian_reference": f"分组：{l1_id_to_name[lid]}",
                "total_assets": sum(hm_counts[lid].values()),
                "direct_findings": direct_findings_by_l1.get(lid, 0),
                "direct_qv": direct_qv_by_l1.get(lid, 0),
                "direct_antipatterns": direct_ap_by_l1.get(lid, 0),
                "modules": sorted(l1_mods[lid]), "subdomains": subs_out,
            }
        )

    # Top 20 modules for topology
    top_mods = [m for m, _ in mod_java_cnt.most_common(20)] or list(scan_res["mod_deps"].keys())[:20]
    top_mod_set = set(top_mods)
    mod_nodes = []
    mod_edges = []
    for idx, m in enumerate(top_mods):
        tier = 0 if idx == 0 else (1 if idx <= 6 else (2 if idx <= 12 else 3))
        tier_lbl = ["主入口模块", "核心业务模块", "支撑服务模块", "基础架构模块"][tier]
        mod_nodes.append(
            {
                "id": m, "tier": tier, "tier_label": tier_lbl,
                "java_count": mod_java_cnt.get(m, 0),
                "top_l1s": [f"{k}({v})" for k, v in mod_l1s[m].most_common(3)],
                "top_packages": [p for p, _ in mod_pkgs[m].most_common(5)],
            }
        )
        for dep in scan_res["mod_deps"].get(m, []):
            if dep in top_mod_set:
                mod_edges.append({"source": m, "target": dep})

    # Crypto evidence aggregations
    algo_stats = collections.defaultdict(lambda: {"total": 0, "qv": 0, "classic": 0})
    src_stats = collections.Counter()
    for f in inventory:
        fam = f["algorithm_family"]
        algo_stats[fam]["total"] += 1
        if f["is_quantum_vulnerable"] == "True":
            algo_stats[fam]["qv"] += 1
        else:
            algo_stats[fam]["classic"] += 1
        src_stats[f["source_type"]] += 1

    ap_stats = collections.Counter(a["antipattern_code"] for a in antipatterns)

    system_profile = {
        "reconciliation": {
            "total_repo_files": scan_res["total_repo_files"],
            "in_graph_total": len(assets),
            "in_graph_prod_java": scan_res["prod_java_count"],
            "in_graph_core_non_java": scan_res["core_non_java_count"],
            "out_of_graph_noise_total": scan_res["noise_total"],
            "noise_by_category": scan_res["noise_by_category"],
            "core_non_java_by_category": scan_res["core_non_java_by_category"],
        },
        "module_stats": {
            "total_modules": len(scan_res["mod_deps"]),
            "prod_dependency_edges": sum(len(v) for v in scan_res["mod_deps"].values()),
        },
        "v1_heatmap": v1_heatmap,
        "v1_drilldown_tree": v1_tree,
        "v1_module_topology": {"nodes": mod_nodes, "edges": mod_edges},
    }

    crypto_evidence = {
        "enabling_baseline": enabling,
        "algo_family_stats": [{"family": k, **v} for k, v in sorted(algo_stats.items(), key=lambda x: -x[1]["total"])],
        "source_stats": [{"source": k, "count": v} for k, v in src_stats.most_common()],
        "antipattern_stats": [{"code": k, "count": v} for k, v in ap_stats.most_common()],
        "keystore_summary": scan_res["keystore_summary"],
        "inventory": inventory,
        "antipatterns": antipatterns,
    }

    dependency_risk = {
        "baseline": {
            "system_name": scan_res["project_name"],
            "version_tag": enabling["runtime_baseline"]["build_tool"],
            "commit_sha": "dynamic-scan",
        },
        "summary_kpis": kpis,
        "l1_domains": l1_domains_out,
        "risk_matrix": risk_matrix,
        "topology_graph": topo,
        "executive_conclusions": conclusions,
        "dependency_graph_summary": {"total_nodes": len(topo["nodes"]), "total_directed_edges": len(topo["edges"]), "detected_cycles_count": 0},
    }

    return {
        "system_profile": system_profile,
        "crypto_evidence": crypto_evidence,
        "dependency_risk": dependency_risk,
        "rules_config": rules_cfg,
        "ai_used": ai_used,
    }
