"""
FastAPI Main Application for PQC Governance Platform.
Serves both REST APIs (`/api/*`) and the zero-build modular frontend (`frontend/`).
"""

from __future__ import annotations

import collections
import os
import pathlib
import threading
import urllib.parse
import uuid
import zipfile
from contextlib import asynccontextmanager
from typing import Any, Dict, List

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles

from backend.database import (
    UPLOADS_DIR,
    create_project,
    delete_project,
    get_llm_config,
    get_project,
    init_db,
    list_projects,
    load_project_shards,
    mask_api_key,
    save_llm_config,
)
from backend.llm_client import PROVIDER_PRESETS, test_llm_connection
from backend.report_generator import generate_markdown_report, generate_standalone_html
from backend.scanner.pipeline import run_project_scan_job
from backend.schemas import (
    AlgoStatItem,
    LLMConfigIn,
    LLMConfigOut,
    LLMTestRequest,
    LLMTestResp,
    PortfolioOverview,
    PortfolioProjectCard,
    ProjectCreateLocal,
    ProjectStatusResp,
    ProjectSummary,
    ScanTriggerRequest,
    SummaryKPIs,
)
from backend.seed_fineract import seed_fineract_if_needed

PLATFORM_ROOT = pathlib.Path(__file__).resolve().parents[1]
FRONTEND_DIR = PLATFORM_ROOT / "frontend"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    seed_fineract_if_needed()
    yield


app = FastAPI(
    title="PQC 抗量子密码资产治理与迁移评估平台",
    version="3.0.0",
    description="多项目 Java 生态 PQC 静态发现、ETSI 依赖图、开源大模型（DeepSeek/Qwen）语义复核与可视化治理平台",
    lifespan=lifespan,
)


def _to_project_summary(p: Dict[str, Any]) -> ProjectSummary:
    return ProjectSummary(
        id=p["id"],
        name=p["name"],
        description=p.get("description", ""),
        source_type=p["source_type"],
        source_path=p["source_path"],
        status=p["status"],
        progress_pct=p["progress_pct"],
        current_stage=p["current_stage"],
        error_message=p.get("error_message"),
        ai_used=bool(p.get("ai_used")),
        ai_model=p.get("ai_model"),
        kpis=SummaryKPIs(**(p.get("kpis") or {})),
        created_at=p["created_at"],
        updated_at=p["updated_at"],
    )


def _spawn_scan(project_id: str, use_ai: bool = True) -> None:
    t = threading.Thread(target=run_project_scan_job, args=(project_id, use_ai), daemon=True)
    t.start()


# =====================================================================
# 1. Global Portfolio Overview API (Canonical PQC Taxonomy & EU/EO Lines)
# =====================================================================

def _canonical_algo_family(raw: str) -> str:
    """Map raw algorithm family names to the 5 authoritative NIST IR 8547 + CycloneDX 1.6 primitive families."""
    up = (raw or "").upper()
    if any(k in up for k in ("SIGNATURE", "JWT", "OAUTH", "JWS", "OIDC", "ECDSA", "ED25519", "EDDSA", "DSA", "LEGACY", "ESAPI", "数字签名")):
        return "数字签名 (Digital Signature · 2031线)"
    if any(k in up for k in ("TLS", "PKI", "KEYSTORE", "X.509", "SSL", "KEM", "KEY_ESTABLISHMENT", "DH", "ECDH", "X25519", "RSA", "SM2", "密钥建立")):
        return "密钥建立 (Key Establishment · 2030线)"
    if any(k in up for k in ("AES", "SM4", "SYMMETRIC", "CHACHA", "DES", "RC4", "对称加密")):
        return "对称加密 (Symmetric Cipher)"
    if any(k in up for k in ("KDF", "PBKDF", "PASSWORD", "BCRYPT", "ARGON", "OTP", "PRNG", "DRBG", "RANDOM", "密钥派生")):
        return "密钥派生与随机数 (KDF & DRBG)"
    if any(k in up for k in ("HASH", "SHA", "MAC", "HMAC", "SM3", "MD5", "DIGEST", "杂凑")):
        return "杂凑与消息认证 (Hash & MAC)"
    return "密钥建立 (Key Establishment · 2030线)" if "ASYM" in up else "杂凑与消息认证 (Hash & MAC)"


@app.get("/api/portfolio", response_model=PortfolioOverview)
def api_portfolio() -> PortfolioOverview:
    projects = list_projects()
    cards: List[PortfolioProjectCard] = []
    global_algos: Dict[str, Dict[str, int]] = collections.defaultdict(lambda: {"total": 0, "qv": 0, "classic": 0})
    recent: List[Dict[str, Any]] = []

    tot_assets = tot_find = tot_qv = tot_p1 = tot_ap = tot_crit = 0
    tot_kem_2030 = tot_sig_2031 = jdk_ready_cnt = 0
    completed_cnt = scanning_cnt = 0

    for p in projects:
        k = p.get("kpis") or {}
        if p["status"] == "COMPLETED":
            completed_cnt += 1
        elif p["status"] in ("SCANNING", "AI_REVIEWING"):
            scanning_cnt += 1

        jdk_ver = "Unknown"
        kem_2030 = 0
        sig_2031 = 0
        eu_tier = "LOW"
        shards = load_project_shards(p["id"]) if p["status"] == "COMPLETED" else None
        if shards:
            jdk_ver = str(shards["crypto_evidence"]["enabling_baseline"]["runtime_baseline"].get("jdk_toolchain_version", "Unknown"))
            for a in shards["crypto_evidence"].get("algo_family_stats", []):
                fam = _canonical_algo_family(a["family"])
                global_algos[fam]["total"] += int(a["total"])
                global_algos[fam]["qv"] += int(a["qv"])
                global_algos[fam]["classic"] += int(a["classic"])

            rm_list = shards["dependency_risk"].get("risk_matrix", [])
            tiers = {r.get("eu_risk_tier", "LOW") for r in rm_list}
            if "HIGH" in tiers:
                eu_tier = "HIGH"
            elif "MEDIUM" in tiers:
                eu_tier = "MEDIUM"
            for r in rm_list:
                fn = str(r.get("pqc_target_function", "")).upper()
                if r.get("hndl_exposed") == "True" or "KEY_ESTABLISHMENT" in fn:
                    kem_2030 += 1
                if "SIGNATURE" in fn or "SIG" in fn:
                    sig_2031 += 1

        jdk_ready = jdk_ver.isdigit() and int(jdk_ver) >= 24
        if p["status"] == "COMPLETED" and jdk_ready:
            jdk_ready_cnt += 1

        p1 = int(k.get("p1_high_gcs", 0))
        qv = int(k.get("quantum_vulnerable_findings", 0))
        crit = int(k.get("critical_antipatterns", 0))

        tot_assets += int(k.get("in_graph_assets", 0))
        tot_find += int(k.get("total_findings", 0))
        tot_qv += qv
        tot_p1 += p1
        tot_kem_2030 += kem_2030
        tot_sig_2031 += sig_2031
        tot_ap += int(k.get("total_antipatterns", 0))
        tot_crit += crit

        cards.append(
            PortfolioProjectCard(
                id=p["id"],
                name=p["name"],
                source_type=p["source_type"],
                status=p["status"],
                jdk_version=jdk_ver,
                jdk_ready=jdk_ready,
                in_graph_assets=int(k.get("in_graph_assets", 0)),
                graph_components=int(k.get("graph_components", 0)),
                p1_high_gcs=p1,
                kem_2030_gcs=kem_2030,
                sig_2031_gcs=sig_2031,
                eu_highest_tier=eu_tier,
                total_findings=int(k.get("total_findings", 0)),
                quantum_vulnerable_findings=qv,
                total_antipatterns=int(k.get("total_antipatterns", 0)),
                critical_antipatterns=crit,
                updated_at=p["updated_at"],
            )
        )
        recent.append(
            {
                "project_id": p["id"],
                "project_name": p["name"],
                "status": p["status"],
                "stage": p["current_stage"],
                "progress_pct": p["progress_pct"],
                "updated_at": p["updated_at"],
            }
        )

    algo_list = [
        AlgoStatItem(family=fam, total=v["total"], qv=v["qv"], classic=v["classic"])
        for fam, v in sorted(global_algos.items(), key=lambda x: -x[1]["total"])[:10]
    ]

    return PortfolioOverview(
        total_projects=len(projects),
        completed_projects=completed_cnt,
        scanning_projects=scanning_cnt,
        jdk_ready_projects=jdk_ready_cnt,
        total_in_graph_assets=tot_assets,
        total_findings=tot_find,
        total_quantum_vulnerable=tot_qv,
        total_p1_components=tot_p1,
        total_kem_2030_gcs=tot_kem_2030,
        total_sig_2031_gcs=tot_sig_2031,
        total_antipatterns=tot_ap,
        total_critical_antipatterns=tot_crit,
        projects=cards,
        global_algo_stats=algo_list,
        recent_activities=recent[:10],
    )


# =====================================================================
# 2. Project Management & Scan Job APIs
# =====================================================================

@app.get("/api/projects", response_model=List[ProjectSummary])
def api_list_projects() -> List[ProjectSummary]:
    return [_to_project_summary(p) for p in list_projects()]


@app.post("/api/projects/local", response_model=ProjectSummary)
def api_create_local_project(req: ProjectCreateLocal) -> ProjectSummary:
    if os.environ.get("PUBLIC_DEMO_MODE") == "1":
        raise HTTPException(
            status_code=403,
            detail="当前为公网在线演示模式，为保障服务器安全已禁用本机目录读取，请使用右侧「上传 .zip 源码包」功能。",
        )
    src = pathlib.Path(req.source_path.strip())
    if not src.exists() or not src.is_dir():
        raise HTTPException(status_code=400, detail=f"本机目录不存在或不可访问：{src}")
    pid = f"proj-{uuid.uuid4().hex[:8]}"
    proj = create_project(
        project_id=pid,
        name=req.name.strip(),
        description=req.description.strip(),
        source_type="local_path",
        source_path=str(src.resolve()),
        status="IDLE",
        progress_pct=0,
        current_stage="已登记，准备扫描",
    )
    if req.auto_scan:
        _spawn_scan(pid, use_ai=req.use_ai)
    return _to_project_summary(get_project(pid) or proj)


@app.post("/api/projects/upload", response_model=ProjectSummary)
async def api_upload_zip_project(
    name: str = Form(...),
    description: str = Form(""),
    auto_scan: bool = Form(True),
    use_ai: bool = Form(True),
    file: UploadFile = File(...),
) -> ProjectSummary:
    if not file.filename or not file.filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="请上传 .zip 格式的源码压缩包")

    pid = f"proj-{uuid.uuid4().hex[:8]}"
    dest_dir = UPLOADS_DIR / pid
    dest_dir.mkdir(parents=True, exist_ok=True)
    zip_path = dest_dir / "source.zip"

    content = await file.read()
    zip_path.write_bytes(content)

    extract_dir = dest_dir / "src"
    extract_dir.mkdir(parents=True, exist_ok=True)
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            # Guard against zip slip
            for member in zf.namelist():
                target = (extract_dir / member).resolve()
                if not str(target).startswith(str(extract_dir.resolve())):
                    raise HTTPException(status_code=400, detail="压缩包包含非法路径")
            zf.extractall(extract_dir)
    except zipfile.BadZipFile:
        raise HTTPException(status_code=400, detail="上传的文件不是有效的 ZIP 压缩包")
    finally:
        zip_path.unlink(missing_ok=True)

    # Unwrap single top-level folder inside ZIP for cleaner paths
    children = [c for c in extract_dir.iterdir() if c.name != "__MACOSX"]
    scan_root = children[0] if len(children) == 1 and children[0].is_dir() else extract_dir

    proj = create_project(
        project_id=pid,
        name=name.strip(),
        description=description.strip(),
        source_type="zip_upload",
        source_path=str(scan_root.resolve()),
        status="IDLE",
        progress_pct=0,
        current_stage="ZIP 解压完成，准备扫描",
    )
    if auto_scan:
        _spawn_scan(pid, use_ai=use_ai)
    return _to_project_summary(get_project(pid) or proj)


@app.post("/api/projects/{project_id}/scan", response_model=ProjectSummary)
def api_trigger_scan(project_id: str, req: ScanTriggerRequest) -> ProjectSummary:
    proj = get_project(project_id)
    if not proj:
        raise HTTPException(status_code=404, detail="项目不存在")
    if proj["status"] in ("SCANNING", "AI_REVIEWING"):
        return _to_project_summary(proj)
    _spawn_scan(project_id, use_ai=req.use_ai)
    return _to_project_summary(get_project(project_id) or proj)


@app.get("/api/projects/{project_id}/status", response_model=ProjectStatusResp)
def api_project_status(project_id: str) -> ProjectStatusResp:
    proj = get_project(project_id)
    if not proj:
        raise HTTPException(status_code=404, detail="项目不存在")
    return ProjectStatusResp(
        id=proj["id"],
        name=proj["name"],
        status=proj["status"],
        progress_pct=proj["progress_pct"],
        current_stage=proj["current_stage"],
        error_message=proj.get("error_message"),
        logs=proj.get("logs", []),
        updated_at=proj["updated_at"],
    )


@app.get("/api/projects/{project_id}/shards")
def api_project_shards(project_id: str) -> Dict[str, Any]:
    proj = get_project(project_id)
    if not proj:
        raise HTTPException(status_code=404, detail="项目不存在")
    shards = load_project_shards(project_id)
    if not shards:
        raise HTTPException(status_code=409, detail="该项目尚未完成扫描，暂无可视化数据分片")
    return {"project": _to_project_summary(proj).model_dump(), **shards}


@app.delete("/api/projects/{project_id}")
def api_delete_project(project_id: str) -> Dict[str, Any]:
    if not delete_project(project_id):
        raise HTTPException(status_code=404, detail="项目不存在")
    return {"ok": True, "deleted_id": project_id}


# =====================================================================
# 3. Report Export APIs (Markdown + Standalone Offline HTML)
# =====================================================================

@app.get("/api/projects/{project_id}/report/markdown")
def api_export_markdown(project_id: str) -> Response:
    proj = get_project(project_id)
    shards = load_project_shards(project_id) if proj else None
    if not proj or not shards:
        raise HTTPException(status_code=404, detail="项目不存在或尚未完成扫描")
    md = generate_markdown_report(proj, shards)
    fname = urllib.parse.quote(f"{proj['name']}_PQC评估报告.md")
    return PlainTextResponse(
        content=md,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename*=UTF-8''{fname}"},
    )


@app.get("/api/projects/{project_id}/report/html")
def api_export_html(project_id: str) -> Response:
    proj = get_project(project_id)
    shards = load_project_shards(project_id) if proj else None
    if not proj or not shards:
        raise HTTPException(status_code=404, detail="项目不存在或尚未完成扫描")
    html = generate_standalone_html(_to_project_summary(proj).model_dump(), shards)
    fname = urllib.parse.quote(f"{proj['name']}_PQC交互看板_单文件离线版.html")
    return HTMLResponse(
        content=html,
        headers={"Content-Disposition": f"attachment; filename*=UTF-8''{fname}"},
    )


# =====================================================================
# 4. Open-Source LLM Configuration APIs (DeepSeek / Qwen / Ollama)
# =====================================================================

@app.get("/api/settings/presets")
def api_llm_presets() -> Dict[str, Any]:
    return {"presets": PROVIDER_PRESETS}


@app.get("/api/settings/llm", response_model=LLMConfigOut)
def api_get_llm_config() -> LLMConfigOut:
    cfg = get_llm_config()
    key = cfg.get("api_key", "")
    return LLMConfigOut(
        provider=cfg["provider"],
        base_url=cfg["base_url"],
        api_key_masked=mask_api_key(key),
        has_api_key=bool(key),
        model_name=cfg["model_name"],
        enabled=bool(cfg.get("enabled")),
        temperature=float(cfg.get("temperature", 0.2)),
        timeout_sec=int(cfg.get("timeout_sec", 30)),
    )


@app.put("/api/settings/llm", response_model=LLMConfigOut)
def api_update_llm_config(req: LLMConfigIn) -> LLMConfigOut:
    existing = get_llm_config()
    data = req.model_dump()
    # Preserve stored key if user left input blank and didn't overwrite it
    if not data["api_key"].strip() and existing.get("api_key"):
        data["api_key"] = existing["api_key"]
    saved = save_llm_config(data)
    return api_get_llm_config()


@app.post("/api/settings/llm/test", response_model=LLMTestResp)
def api_test_llm(req: LLMTestRequest) -> LLMTestResp:
    cfg = req.model_dump()
    if not cfg.get("api_key", "").strip():
        cfg["api_key"] = get_llm_config().get("api_key", "")
    res = test_llm_connection(cfg)
    return LLMTestResp(**res)


# =====================================================================
# 5. Frontend Static Hosting
# =====================================================================

if FRONTEND_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")
