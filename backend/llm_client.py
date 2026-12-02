"""
Unified OpenAI-Compatible LLM Client (DeepSeek / Qwen / Ollama / Custom).
Uses pure Python stdlib `urllib.request` so zero extra HTTP client packages are required.
Gracefully degrades to deterministic rule-based generation when disabled, unconfigured, or unreachable.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple


PROVIDER_PRESETS: Dict[str, Dict[str, str]] = {
    "deepseek": {
        "label": "DeepSeek 官方 API",
        "base_url": "https://api.deepseek.com/v1",
        "model_name": "deepseek-chat",
    },
    "qwen": {
        "label": "通义千问 Qwen（阿里云百炼 DashScope 兼容模式）",
        "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "model_name": "qwen-plus",
    },
    "ollama": {
        "label": "本地 Ollama（Qwen / DeepSeek-R1 本地部署）",
        "base_url": "http://127.0.0.1:11434/v1",
        "model_name": "qwen2.5:14b",
    },
    "custom": {
        "label": "自定义 OpenAI 兼容接口（vLLM / OneAPI / 私有化部署）",
        "base_url": "http://127.0.0.1:8000/v1",
        "model_name": "custom-model",
    },
}


def _endpoint_url(base_url: str) -> str:
    clean = base_url.strip().rstrip("/")
    if clean.endswith("/chat/completions"):
        return clean
    return f"{clean}/chat/completions"


def is_llm_ready(cfg: Dict[str, Any]) -> bool:
    if not cfg.get("enabled"):
        return False
    if not cfg.get("base_url") or not cfg.get("model_name"):
        return False
    # Ollama and local custom servers may not need an API key
    if cfg.get("provider") in ("deepseek", "qwen") and not cfg.get("api_key"):
        return False
    return True


def call_chat_completion(
    cfg: Dict[str, Any],
    system_prompt: str,
    user_prompt: str,
    *,
    max_tokens: int = 1200,
) -> Tuple[Optional[str], int, Optional[str]]:
    """Call OpenAI-compatible chat completions endpoint. Returns (content, latency_ms, error)."""
    url = _endpoint_url(cfg.get("base_url", ""))
    payload = {
        "model": cfg.get("model_name", "deepseek-chat"),
        "temperature": float(cfg.get("temperature", 0.2)),
        "max_tokens": max_tokens,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    api_key = (cfg.get("api_key") or "").strip()
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    t0 = time.perf_counter()
    timeout = int(cfg.get("timeout_sec", 30))
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        latency_ms = int((time.perf_counter() - t0) * 1000)
        data = json.loads(raw)
        content = data["choices"][0]["message"]["content"]
        return content, latency_ms, None
    except urllib.error.HTTPError as e:
        latency_ms = int((time.perf_counter() - t0) * 1000)
        body = e.read().decode("utf-8", errors="replace")[:300]
        return None, latency_ms, f"HTTP {e.code}: {body}"
    except Exception as e:
        latency_ms = int((time.perf_counter() - t0) * 1000)
        return None, latency_ms, str(e)


def _extract_json_block(text: str) -> Any:
    text = text.strip()
    # Strip <think>...</think> reasoning blocks (DeepSeek-R1 / QwQ / Qwen3)
    text = re.sub(r"<think>[\s\S]*?</think>", "", text, flags=re.I).strip()
    m = re.search(r"```(?:json)?\s*([\s\S]*?)```", text)
    if m:
        text = m.group(1).strip()
    try:
        return json.loads(text)
    except Exception:
        # Fallback: locate first JSON array [...] or object {...}
        arr_m = re.search(r"(\[[\s\S]*\])", text)
        if arr_m:
            return json.loads(arr_m.group(1))
        obj_m = re.search(r"(\{[\s\S]*\})", text)
        if obj_m:
            return json.loads(obj_m.group(1))
        raise


def test_llm_connection(cfg: Dict[str, Any]) -> Dict[str, Any]:
    content, latency_ms, err = call_chat_completion(
        cfg,
        "You are a concise connectivity probe.",
        "Reply with exactly: PQC_LLM_OK",
        max_tokens=32,
    )
    if err or content is None:
        return {"ok": False, "latency_ms": latency_ms, "reply_preview": "", "error": err or "Empty response"}
    return {"ok": True, "latency_ms": latency_ms, "reply_preview": content.strip()[:120], "error": None}


def ai_generate_conclusions(
    cfg: Dict[str, Any],
    project_name: str,
    kpis: Dict[str, Any],
    jdk_version: str,
    risk_matrix: List[Dict[str, Any]],
) -> Optional[List[Dict[str, str]]]:
    """Ask DeepSeek/Qwen to synthesize 3 executive conclusions grounded strictly in measured metrics."""
    if not is_llm_ready(cfg):
        return None
    sys_prompt = (
        "你是一位资深银行密码与抗量子密码（PQC）迁移评估专家。请严格基于提供的静态扫描实证数据，"
        "输出恰好 3 条中文高管研判结论。严禁编造输入中不存在的数字或文件名。"
        "仅返回合法 JSON 数组，每项包含字段：title, tone(green|blue|amber|red), body, evidence_chain。"
    )
    gc_brief = [
        {
            "id": r["graph_component_id"],
            "name": r["component_name_zh"],
            "tier": r["eu_risk_tier"],
            "priority": f"P{r['pqfif_priority_rank_1to4']}",
            "findings": r["finding_count"],
            "qv": r["quantum_vulnerable_finding_count"],
            "antipatterns": r["antipattern_count"],
            "deadline": r["target_deadline_ref"],
        }
        for r in risk_matrix[:7]
    ]
    user_prompt = json.dumps(
        {
            "project_name": project_name,
            "jdk_version": jdk_version,
            "kpis": kpis,
            "graph_components": gc_brief,
        },
        ensure_ascii=False,
    )
    content, _, err = call_chat_completion(cfg, sys_prompt, user_prompt, max_tokens=1100)
    if err or not content:
        return None
    try:
        parsed = _extract_json_block(content)
        if isinstance(parsed, dict):
            # Unwrap {"conclusions": [...]} or any single list value
            for v in parsed.values():
                if isinstance(v, list):
                    parsed = v
                    break
        if not isinstance(parsed, list) or len(parsed) < 1:
            return None
        cleaned = []
        for item in parsed[:3]:
            if not isinstance(item, dict) or not item.get("title") or not item.get("body"):
                continue
            tone = item.get("tone", "blue")
            if tone not in ("green", "blue", "amber", "red"):
                tone = "blue"
            cleaned.append(
                {
                    "title": str(item["title"])[:80],
                    "tone": tone,
                    "body": str(item["body"])[:360],
                    "evidence_chain": str(item.get("evidence_chain", "由开源大模型基于本次静态扫描实证数据综合推导"))[:240],
                    "generated_by": "llm",
                }
            )
        return cleaned if len(cleaned) >= 2 else None
    except Exception:
        return None
