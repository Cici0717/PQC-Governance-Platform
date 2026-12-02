#!/usr/bin/env python3
"""
One-command launcher for PQC Governance Platform.
Supports local dev (`python run.py` -> 127.0.0.1:8080) and cloud containers (`HOST=0.0.0.0 PORT=7860`).
"""

import os
import pathlib
import sys
import uvicorn

ROOT = pathlib.Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8080"))
    print("=" * 68)
    print("  PQC 抗量子密码资产治理与迁移评估平台已启动")
    print(f"  Web 控制台  : http://{host}:{port}")
    print(f"  Swagger 文档: http://{host}:{port}/docs")
    print("=" * 68)
    uvicorn.run("backend.app:app", host=host, port=port, reload=False)
