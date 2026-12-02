"""
SQLite Persistence Layer for PQC Governance Platform.
Stores project metadata, scan status/logs, LLM settings, and manages per-project
artifact shard directories under `storage/artifacts/<project_id>/`.
"""

from __future__ import annotations

import datetime
import json
import pathlib
import shutil
import sqlite3
from typing import Any, Dict, List, Optional

PLATFORM_ROOT = pathlib.Path(__file__).resolve().parents[1]
STORAGE_DIR = PLATFORM_ROOT / "storage"
DB_PATH = STORAGE_DIR / "platform.db"
UPLOADS_DIR = STORAGE_DIR / "uploads"
ARTIFACTS_DIR = STORAGE_DIR / "artifacts"
CONFIG_DIR = PLATFORM_ROOT / "config"


def utc_now_iso() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def get_conn() -> sqlite3.Connection:
    STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_conn()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS projects (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT DEFAULT '',
                source_type TEXT NOT NULL,
                source_path TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'IDLE',
                progress_pct INTEGER NOT NULL DEFAULT 0,
                current_stage TEXT NOT NULL DEFAULT '等待扫描',
                error_message TEXT,
                ai_used INTEGER NOT NULL DEFAULT 0,
                ai_model TEXT,
                kpis_json TEXT NOT NULL DEFAULT '{}',
                logs_json TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )
        conn.commit()
    finally:
        conn.close()


# ---------------- Project CRUD ----------------

def _row_to_project(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "description": row["description"] or "",
        "source_type": row["source_type"],
        "source_path": row["source_path"],
        "status": row["status"],
        "progress_pct": row["progress_pct"],
        "current_stage": row["current_stage"],
        "error_message": row["error_message"],
        "ai_used": bool(row["ai_used"]),
        "ai_model": row["ai_model"],
        "kpis": json.loads(row["kpis_json"] or "{}"),
        "logs": json.loads(row["logs_json"] or "[]"),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def list_projects() -> List[Dict[str, Any]]:
    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM projects ORDER BY updated_at DESC").fetchall()
        return [_row_to_project(r) for r in rows]
    finally:
        conn.close()


def get_project(project_id: str) -> Optional[Dict[str, Any]]:
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        return _row_to_project(row) if row else None
    finally:
        conn.close()


def create_project(
    project_id: str,
    name: str,
    description: str,
    source_type: str,
    source_path: str,
    status: str = "IDLE",
    progress_pct: int = 0,
    current_stage: str = "等待扫描",
    kpis: Optional[Dict[str, Any]] = None,
    logs: Optional[List[str]] = None,
    ai_used: bool = False,
    ai_model: Optional[str] = None,
) -> Dict[str, Any]:
    now = utc_now_iso()
    conn = get_conn()
    try:
        conn.execute(
            """
            INSERT INTO projects (
                id, name, description, source_type, source_path, status,
                progress_pct, current_stage, ai_used, ai_model,
                kpis_json, logs_json, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                project_id, name, description, source_type, source_path, status,
                progress_pct, current_stage, 1 if ai_used else 0, ai_model,
                json.dumps(kpis or {}, ensure_ascii=False),
                json.dumps(logs or [], ensure_ascii=False),
                now, now,
            ),
        )
        conn.commit()
    finally:
        conn.close()
    return get_project(project_id)  # type: ignore


def update_project_progress(
    project_id: str,
    *,
    status: Optional[str] = None,
    progress_pct: Optional[int] = None,
    current_stage: Optional[str] = None,
    error_message: Optional[str] = None,
    kpis: Optional[Dict[str, Any]] = None,
    append_log: Optional[str] = None,
    reset_logs: bool = False,
    ai_used: Optional[bool] = None,
    ai_model: Optional[str] = None,
) -> None:
    proj = get_project(project_id)
    if not proj:
        return
    logs = [] if reset_logs else list(proj.get("logs", []))
    if append_log:
        logs.append(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] {append_log}")

    conn = get_conn()
    try:
        conn.execute(
            """
            UPDATE projects SET
                status = ?,
                progress_pct = ?,
                current_stage = ?,
                error_message = ?,
                ai_used = ?,
                ai_model = ?,
                kpis_json = ?,
                logs_json = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                status if status is not None else proj["status"],
                progress_pct if progress_pct is not None else proj["progress_pct"],
                current_stage if current_stage is not None else proj["current_stage"],
                error_message,
                (1 if ai_used else 0) if ai_used is not None else (1 if proj["ai_used"] else 0),
                ai_model if ai_model is not None else proj["ai_model"],
                json.dumps(kpis if kpis is not None else proj["kpis"], ensure_ascii=False),
                json.dumps(logs[-80:], ensure_ascii=False),
                utc_now_iso(),
                project_id,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def delete_project(project_id: str) -> bool:
    proj = get_project(project_id)
    if not proj:
        return False
    conn = get_conn()
    try:
        conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))
        conn.commit()
    finally:
        conn.close()
    art_dir = ARTIFACTS_DIR / project_id
    if art_dir.exists():
        shutil.rmtree(art_dir, ignore_errors=True)
    if proj["source_type"] == "zip_upload":
        up_dir = UPLOADS_DIR / project_id
        if up_dir.exists():
            shutil.rmtree(up_dir, ignore_errors=True)
    return True


# ---------------- Shard Persistence ----------------

def project_artifact_dir(project_id: str) -> pathlib.Path:
    d = ARTIFACTS_DIR / project_id
    d.mkdir(parents=True, exist_ok=True)
    return d


def save_project_shards(
    project_id: str,
    system_profile: Dict[str, Any],
    crypto_evidence: Dict[str, Any],
    dependency_risk: Dict[str, Any],
    rules_config: Dict[str, Any],
) -> None:
    d = project_artifact_dir(project_id)
    for name, obj in (
        ("system_profile.json", system_profile),
        ("crypto_evidence.json", crypto_evidence),
        ("dependency_risk.json", dependency_risk),
        ("rules_config.json", rules_config),
    ):
        (d / name).write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")


def load_project_shards(project_id: str) -> Optional[Dict[str, Any]]:
    d = ARTIFACTS_DIR / project_id
    if not (d / "dependency_risk.json").is_file():
        return None
    out: Dict[str, Any] = {}
    for key in ("system_profile", "crypto_evidence", "dependency_risk", "rules_config"):
        p = d / f"{key}.json"
        if not p.is_file():
            return None
        out[key] = json.loads(p.read_text(encoding="utf-8"))
    return out


# ---------------- Settings (LLM & Rules) ----------------

DEFAULT_LLM_CONFIG: Dict[str, Any] = {
    "provider": "deepseek",
    "base_url": "https://api.deepseek.com/v1",
    "api_key": "",
    "model_name": "deepseek-chat",
    "enabled": False,
    "temperature": 0.2,
    "timeout_sec": 30,
}


def get_llm_config() -> Dict[str, Any]:
    conn = get_conn()
    try:
        row = conn.execute("SELECT value_json FROM settings WHERE key = 'llm_config'").fetchone()
        if not row:
            return dict(DEFAULT_LLM_CONFIG)
        cfg = dict(DEFAULT_LLM_CONFIG)
        cfg.update(json.loads(row["value_json"]))
        return cfg
    finally:
        conn.close()


def save_llm_config(cfg: Dict[str, Any]) -> Dict[str, Any]:
    existing = get_llm_config()
    merged = dict(existing)
    merged.update(cfg)
    # Keep existing key if caller passes empty string while already having one and didn't explicitly clear
    conn = get_conn()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value_json, updated_at) VALUES ('llm_config', ?, ?)",
            (json.dumps(merged, ensure_ascii=False), utc_now_iso()),
        )
        conn.commit()
    finally:
        conn.close()
    return merged


def mask_api_key(key: str) -> str:
    if not key:
        return ""
    if len(key) <= 8:
        return "*" * len(key)
    return f"{key[:4]}{'*' * (len(key) - 8)}{key[-4:]}"


def load_default_rules_config() -> Dict[str, Any]:
    p = CONFIG_DIR / "pqc_rules_and_playbook.json"
    return json.loads(p.read_text(encoding="utf-8"))
