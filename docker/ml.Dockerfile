FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    HF_HOME=/cache/hf NUMBA_CACHE_DIR=/tmp/numba
RUN apt-get update && apt-get install -y --no-install-recommends build-essential && rm -rf /var/lib/apt/lists/*
WORKDIR /app
# CPU-only torch first (much smaller than the CUDA build)
RUN pip install torch==2.5.1 --index-url https://download.pytorch.org/whl/cpu
COPY requirements-app.txt requirements-ml.txt ./
RUN pip install -r requirements-ml.txt
COPY common/ common/
COPY db/ db/
COPY pipeline/ pipeline/
COPY mitre/ mitre/
COPY ml/ ml/
COPY scripts/ scripts/
