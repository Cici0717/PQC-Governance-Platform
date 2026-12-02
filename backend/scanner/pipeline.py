"""
Background Asynchronous Scan Orchestrator.
Runs in a worker thread, updates SQLite status/progress/logs at every stage,
and persists the 4 standardized JSON shards.
"""

from __future__ import annotations

import pathlib
import traceback

from backend.database import (
    get_llm_config,
    get_project,
    load_default_rules_config,
    save_project_shards,
    update_project_progress,
)
from backend.llm_client import is_llm_ready
from backend.scanner.graph_and_risk import build_all_shards
from backend.scanner.java_scanner import scan_repository


def run_project_scan_job(project_id: str, use_ai: bool = True) -> None:
    proj = get_project(project_id)
    if not proj:
        return
    src_path = pathlib.Path(proj["source_path"])
    update_project_progress(
        project_id,
        status="SCANNING",
        progress_pct=5,
        current_stage="初始化扫描任务",
        error_message=None,
        reset_logs=True,
        append_log=f"开始扫描项目 [{proj['name']}]，源码目录：{src_path}",
    )

    if not src_path.exists() or not src_path.is_dir():
        update_project_progress(
            project_id,
            status="FAILED",
            progress_pct=0,
            current_stage="扫描失败：源码目录不存在",
            error_message=f"目录不存在或不可读：{src_path}",
            append_log=f"[ERROR] 源码目录不存在：{src_path}",
        )
        return

    try:
        def on_progress(pct: int, stage: str) -> None:
            update_project_progress(
                project_id,
                status="SCANNING",
                progress_pct=pct,
                current_stage=stage,
                append_log=stage,
            )

        scan_res = scan_repository(src_path, proj["name"], progress_cb=on_progress)

        llm_cfg = get_llm_config()
        ai_ready = use_ai and is_llm_ready(llm_cfg)
        if ai_ready:
            update_project_progress(
                project_id,
                status="AI_REVIEWING",
                progress_pct=72,
                current_stage=f"调用开源大模型 ({llm_cfg['model_name']}) 生成动态研判结论",
                append_log=f"已启用 AI 接口 ({llm_cfg['provider']} / {llm_cfg['model_name']})，正在执行语义增强与结论推导...",
            )
        else:
            update_project_progress(
                project_id,
                status="SCANNING",
                progress_pct=72,
                current_stage="构建 ETSI 依赖拓扑与动态风险评估（规则引擎模式）",
                append_log="未启用外部大模型接口，自动采用内置确定性规则引擎生成结论与拓扑。",
            )

        rules_cfg = load_default_rules_config()
        shards = build_all_shards(scan_res, rules_cfg, llm_cfg, use_ai=use_ai)

        update_project_progress(
            project_id,
            progress_pct=92,
            current_stage="持久化 4 份标准化数据分片",
            append_log="正在保存 system_profile / crypto_evidence / dependency_risk / rules_config 分片...",
        )
        save_project_shards(
            project_id,
            shards["system_profile"],
            shards["crypto_evidence"],
            shards["dependency_risk"],
            shards["rules_config"],
        )

        kpis = shards["dependency_risk"]["summary_kpis"]
        update_project_progress(
            project_id,
            status="COMPLETED",
            progress_pct=100,
            current_stage="扫描完成",
            kpis=kpis,
            ai_used=shards["ai_used"],
            ai_model=llm_cfg["model_name"] if shards["ai_used"] else None,
            append_log=(
                f"扫描完成！入图 {kpis['in_graph_assets']} 资产，发现 {kpis['total_findings']} 条密码证据"
                f"（量子脆弱 {kpis['quantum_vulnerable_findings']} 条），聚合 {kpis['graph_components']} 个图组件，"
                f"检出 {kpis['total_antipatterns']} 条反模式。"
            ),
        )
    except Exception as exc:
        tb = traceback.format_exc(limit=4)
        update_project_progress(
            project_id,
            status="FAILED",
            current_stage="扫描异常终止",
            error_message=str(exc),
            append_log=f"[ERROR] {exc}\n{tb}",
        )
