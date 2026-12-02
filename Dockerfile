# Production / Cloud Dockerfile (Compatible with Hugging Face Spaces, Render.com & Docker)
FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=7860 \
    PUBLIC_DEMO_MODE=1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/ ./backend/
COPY config/ ./config/
COPY frontend/ ./frontend/
COPY seed_data/ ./seed_data/
COPY run.py ./run.py

RUN mkdir -p /app/storage && chmod -R 777 /app/storage

EXPOSE 7860

CMD ["sh", "-c", "uvicorn backend.app:app --host 0.0.0.0 --port ${PORT:-7860}"]
