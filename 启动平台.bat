@echo off
chcp 65001 >nul
cd /d "%~dp0"

echo ============================================================
echo   PQC 抗量子密码资产治理与迁移评估平台 - 一键启动
echo ============================================================

python --version >nul 2>&1
if errorlevel 1 (
    echo [错误] 未检测到 Python，请先安装 Python 3.10+ 并勾选 Add to PATH。
    pause
    exit /b 1
)

python -c "import fastapi, uvicorn, multipart" >nul 2>&1
if errorlevel 1 (
    echo [提示] 首次运行，正在安装依赖 (fastapi / uvicorn / pydantic / python-multipart)...
    pip install -r requirements.txt
    if errorlevel 1 (
        echo [错误] 依赖安装失败，请检查网络或手动执行: pip install -r requirements.txt
        pause
        exit /b 1
    )
)

echo [启动] 正在启动服务并打开浏览器 http://127.0.0.1:8080 ...
start "" cmd /c "timeout /t 2 /nobreak >nul && start http://127.0.0.1:8080"
python -B run.py
pause
