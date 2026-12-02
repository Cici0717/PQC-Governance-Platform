"""
Dynamic Report Exporter:
  1. Structured Markdown PQC Migration Assessment Report (.md)
  2. Standalone Offline Single-File Interactive HTML Dashboard (.html)
"""

from __future__ import annotations

import datetime
import json
import pathlib
import re
from typing import Any, Dict

PLATFORM_ROOT = pathlib.Path(__file__).resolve().parents[1]
FRONTEND_DIR = PLATFORM_ROOT / "frontend"


def generate_markdown_report(project: Dict[str, Any], shards: Dict[str, Any]) -> str:
    dep = shards["dependency_risk"]
    ev = shards["crypto_evidence"]
    rules = shards["rules_config"]
    k = dep["summary_kpis"]
    rt = ev["enabling_baseline"]["runtime_baseline"]
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    lines = [
        f"# {project['name']} — 抗量子密码（PQC）静态资产治理与迁移评估报告",
        "",
        f"- **生成时间**：`{now}`",
        f"- **项目来源**：`{project['source_type']}` (`{project['source_path']}`)",
        f"- **构建与运行时基线**：`{rt.get('build_tool', 'Java')}` / `Java {rt.get('jdk_toolchain_version', 'Unknown')}` / `Spring Boot {rt.get('spring_boot_version', 'Unknown')}`",
        f"- **AI 语义增强**：`{'已启用 (' + str(project.get('ai_model') or '') + ')' if project.get('ai_used') else '规则引擎确定性生成'}`",
        "",
        "---",
        "",
        "## 一、核心指标总览",
        "",
        "| 评估维度 | 实测数值 | 说明 |",
        "| :--- | :---: | :--- |",
        f"| 全仓原始文件 / 入图核心资产 | **{k['total_repo_files']:,}** / **{k['in_graph_assets']:,}** | 生产 Java {k['prod_java']:,}，核心非 Java {k['core_non_java']:,}，剥离噪音 {k['noise_files']:,} |",
        f"| 业务域 / 模块结构 | **{k['l1_domains']} 大域 / {k['l2_subdomains']} 子域** | 共识别 {k['gradle_modules']} 个构建模块 |",
        f"| 独立密码图组件 (ETSI GC) | **{k['graph_components']} 个** | 其中 P1 高风险 **{k['p1_high_gcs']}** 个，循环依赖 **{k['graph_cycles']}** 个 |",
        f"| 生产级密码发现证据 | **{k['total_findings']} 条** | 量子脆弱 **{k['quantum_vulnerable_findings']}** 条，经典对称/哈希 **{k['total_findings'] - k['quantum_vulnerable_findings']}** 条 |",
        f"| 敏捷性反模式与列宽约束 | **{k['total_antipatterns']} 条** | 含 **{k['critical_antipatterns']}** 条 CRITICAL 级 TLS 校验绕过 |",
        f"| 密码与传输依赖库 | **{k['crypto_libs_total']} 个** | 生产使用 {k['crypto_libs_prod']} 个，仅测试 {k['crypto_libs_total'] - k['crypto_libs_prod']} 个 |",
        "",
        "## 二、核心研判结论与推导依据",
        "",
    ]

    for idx, c in enumerate(dep.get("executive_conclusions", []), start=1):
        lines.append(f"### {idx}. {c['title']}")
        lines.append(f"{c['body']}")
        lines.append(f"> **推导依据**：{c.get('evidence_chain', '')}")
        lines.append("")

    lines.extend([
        "## 三、独立图组件风险分档与迁移规划（ETSI + 欧盟三因子 + 改良 SEC PQFIF）",
        "",
        "| 优先级 / 档位 | 图组件 | 脆弱性功能 | HNDL | 发现/脆弱/反模式 | 建议迁移方式 | 目标时间线 |",
        "| :--- | :--- | :--- | :---: | :---: | :--- | :--- |",
    ])
    for r in dep.get("risk_matrix", []):
        lines.append(
            f"| P{r['pqfif_priority_rank_1to4']} · {r['eu_risk_tier']} ({r['modified_urgency_index']}) | "
            f"**{r['graph_component_id']}** {r['component_name_zh']} | `{r['pqc_target_function']}` | "
            f"{'是' if r['hndl_exposed'] == 'True' else '否'} | "
            f"{r['finding_count']} / {r['quantum_vulnerable_finding_count']} / {r['antipattern_count']} | "
            f"{r['recommended_migration_method']} | {r['target_deadline_ref']} |"
        )

    lines.extend([
        "",
        "## 四、高危敏捷性反模式与列宽约束摘录（Top 20）",
        "",
        "| 级别 | 编号 | 组件 | 反模式编码 | 文件定位 | 风险说明 |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ])
    for a in ev.get("antipatterns", [])[:20]:
        loc = f"`{a['file_path']}:{a['line_number']}`"
        lines.append(f"| {a['severity']} | {a['finding_id']} | {a.get('gc_id', '')} | `{a['antipattern_code']}` | {loc} | {a['detail']} |")

    lines.extend([
        "",
        "## 五、静态扫描盲区与待运维/业务核对清单（UNKNOWN_STATIC）",
        "",
        "| 编号 | 扫描盲区类别 | 待核对具体问题 | 关联组件 | 责任方 |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ])
    for b in rules.get("blind_spots", []):
        lines.append(f"| {b['id']} | {b['category']} | {b['question']} | `{b['gcs']}` | {b['owner']} |")

    return "\n".join(lines) + "\n"


def generate_standalone_html(project: Dict[str, Any], shards: Dict[str, Any]) -> str:
    """Bundle frontend HTML + all CSS + all JS + this project's 4 shards into a single offline HTML."""
    html = (FRONTEND_DIR / "index.html").read_text(encoding="utf-8")

    # Inline all local CSS stylesheets (stripping optional ?v=... cache buster)
    def inline_css(match: re.Match) -> str:
        rel = match.group(1).split("?")[0].lstrip("./").lstrip("/")
        p = FRONTEND_DIR / rel
        if not p.is_file():
            return match.group(0)
        css = p.read_text(encoding="utf-8").replace("</style>", "<\\/style>")
        return f"<style>\n/* === Inlined: {rel} === */\n{css}\n</style>"

    html = re.sub(r'<link\s+rel="stylesheet"\s+href="(/[^"]+\.css(?:\?[^"]*)?|\./[^"]+\.css(?:\?[^"]*)?)"\s*/?>', inline_css, html)

    # Inject offline bootstrap payload right before the first script
    offline_payload = {
        "project": project,
        "shards": shards,
    }
    bootstrap_js = (
        "<script>\n"
        "window.PQC_OFFLINE_BUNDLE = "
        + json.dumps(offline_payload, ensure_ascii=False).replace("</script>", "<\\/script>")
        + ";\n</script>\n"
    )

    def inline_js(match: re.Match) -> str:
        rel = match.group(1).split("?")[0].lstrip("./").lstrip("/")
        p = FRONTEND_DIR / rel
        if not p.is_file():
            return match.group(0)
        js = p.read_text(encoding="utf-8").replace("</script>", "<\\/script>")
        return f"<script>\n/* === Inlined: {rel} === */\n{js}\n</script>"

    html = re.sub(r'<script\s+src="(/[^"]+\.js(?:\?[^"]*)?|\./[^"]+\.js(?:\?[^"]*)?)"></script>', inline_js, html)
    html = html.replace("</body>", f"{bootstrap_js}</body>", 1)
    return html
