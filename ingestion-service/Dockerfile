# ============================================================================
# Privis AIOps — Ingestion Pipeline Service  |  Dockerfile
# ============================================================================
# Multi-stage build: builder installs deps, final image is slim runtime.
# Base: Python 3.12-slim (matches psutil/cryptography prebuilt wheels)
# ============================================================================

# ---- Stage 1: Install dependencies ----
FROM python:3.12-slim AS builder

WORKDIR /build

# Install system deps needed to compile some wheels (psutil, cryptography)
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libffi-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt


# ---- Stage 2: Minimal runtime image ----
FROM python:3.12-slim AS runtime

WORKDIR /app

# Copy pre-installed packages from builder
COPY --from=builder /install /usr/local

# Copy application source
COPY app/ ./app/
COPY scripts/ ./scripts/
COPY test_console.html .

# Environment defaults (override at runtime via -e or .env file)
ENV DATABASE_URL=sqlite:///./aiops_observability.db \
    JWT_SECRET_KEY=change_me_in_production_min_32_chars \
    API_KEY_SALT=change_me_salt_min_16_chars \
    HOST=0.0.0.0 \
    PORT=8000 \
    DEBUG=false \
    HEARTBEAT_TIMEOUT_SECONDS=60

EXPOSE 8000

# Health check — hits /health every 30s
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')"

# Run the ASGI server
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
