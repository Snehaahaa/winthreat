FROM python:3.12-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends git curl sqlite3 && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
# docker build -t winthreat . && docker run --rm -v "$PWD/datasets:/app/datasets" -v "$PWD/data:/app/data" winthreat bash scripts/run_eval.sh
CMD ["bash", "scripts/run_eval.sh"]
