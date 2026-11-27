# One image for every Python service in the lab: simulated tools, agents, evals.
# Base images are pinned by digest; Python dependencies come from uv.lock with hashes.
FROM python@sha256:7249d5587b78209a006dc4a3b5340678f84ea729239193aa559962cd8c1fce50
COPY --from=ghcr.io/astral-sh/uv@sha256:5cc1805e2426484abca4ad46ea783bab281fdb225fd82d8ce6d66a81254bac85 /uv /usr/local/bin/uv

WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN UV_CACHE_DIR=/tmp/uvc uv sync --frozen --no-dev && rm -rf /tmp/uvc

# Source is mounted read-only at /app/src by compose, so edits don't need a rebuild.
ENV PATH=/app/.venv/bin:$PATH \
    PYTHONPATH=/app/src \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
USER 10001:10001
