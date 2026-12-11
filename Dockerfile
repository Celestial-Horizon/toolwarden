# syntax=docker/dockerfile:1

# ToolWarden production image: FastAPI proxy + ONNX Runtime. No PyTorch, no transformers.

# ---- build stage: install the package into a self-contained virtualenv ----------------------
FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}"

WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install . \
    # The image must stay small: fail the build if a training-only dependency sneaks in.
    && ! pip show torch transformers >/dev/null 2>&1 \
    # pip is not needed at runtime (about 13 MB).
    && pip uninstall --yes pip

# ---- runtime stage ---------------------------------------------------------------------------
FROM python:3.12-slim

ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    POLICIES_PATH=/app/policies.yaml \
    MODEL_DIR=/app/models/modernbert_guard_int8

RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin toolwarden

WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
# Default policy; docker-compose mounts the host file over it.
COPY policies.yaml /app/policies.yaml
RUN mkdir -p /app/models

USER toolwarden
EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2).status == 200 else 1)"]

CMD ["uvicorn", "toolwarden.main:app", "--host", "0.0.0.0", "--port", "8080"]
