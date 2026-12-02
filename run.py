#!/usr/bin/env python3
"""
One-command launcher for PQC Governance Platform.
Usage:
    python run.py
"""

import pathlib
import sys
import uvicorn

ROOT = pathlib.Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

if __name__ == "__main__":
    print("=" * 68)
    print("  PQC 抗量子密码资产治理与迁移评估平台已启动")
    print("  Web 控制台  : http://127.0.0.1:8080")
    print("  Swagger 文档: http://127.0.0.1:8080/docs")
    print("=" * 68)
    uvicorn.run("backend.app:app", host="127.0.0.1", port=8080, reload=False)
