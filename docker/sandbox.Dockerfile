# Build: docker build -t pramana-sandbox:latest -f docker/sandbox.Dockerfile .
# Minimal non-root sandbox for Tier-1 Docker Hypothesis PBT witnesses.
# Run with no network, read-only rootfs, dropped capabilities, and resource limits
# (see modules/code_witness.py::build_docker_command).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --system sandbox \
    && useradd --system --gid sandbox --create-home --home-dir /home/sandbox --shell /usr/sbin/nologin sandbox \
    && python -m pip install --no-cache-dir "pytest>=8.0" "hypothesis>=6.100"

WORKDIR /work
USER sandbox

CMD ["pytest", "-q"]
