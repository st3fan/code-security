FROM python:3.15-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -o 10001 -g 10001 -m 0700 /workspaces
RUN pip install --no-cache-dir uv==0.14.0
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project --no-cache
COPY backend/ backend/
COPY examples/hosted.py examples/hosted.py
COPY frontend/ frontend/
ARG CODESEC_REVISION
ENV CODESEC_REVISION=$CODESEC_REVISION
ENV PATH="/app/.venv/bin:$PATH" PYTHONPATH=/app/backend
USER 10001:10001
