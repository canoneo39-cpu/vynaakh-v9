FROM node:22-bookworm-slim AS node_runtime
FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN apt-get update && apt-get install -y --no-install-recommends ffmpeg ca-certificates libstdc++6 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=node_runtime /usr/local/bin/node /usr/local/bin/node
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt "boto3>=1.38,<2" "google-auth[requests]>=2.38,<3"
COPY push_notifications.py account_sync.py shared.py main.py membership.py admin.html member-app.html index.html icon.svg telegram-chat.html ./
COPY *.mp4 *.mp3 ./
RUN useradd --create-home --uid 10001 appuser
USER appuser
EXPOSE 10000
CMD ["sh", "-c", "exec uvicorn account_sync:app --host 0.0.0.0 --port ${PORT:-10000} --workers 1"]
