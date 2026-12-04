FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY requirements-app.txt .
RUN pip install -r requirements-app.txt
COPY common/ common/
COPY db/ db/
COPY pipeline/ pipeline/
COPY dashboard/ dashboard/
COPY llm_responder/ llm_responder/
COPY mitre/ mitre/
COPY ml/ ml/
COPY scripts/ scripts/
COPY tests/ tests/
