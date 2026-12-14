# Коробка «Цех-эксперт»: в образе только загрузчик. Движок скачивается и обновляется сам по лицензии.
FROM python:3.12-slim

# ffmpeg — сборка роликов; tzdata — часовые пояса; шрифты приходят в пакете движка
RUN apt-get update \
 && apt-get install -y --no-install-recommends ffmpeg tzdata \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY tsekh_loader.py .

ENV PYTHONUNBUFFERED=1 \
    DATA_DIR=/data \
    TZ_NAME=Europe/Moscow \
    PORT=8080

CMD ["python", "tsekh_loader.py"]
