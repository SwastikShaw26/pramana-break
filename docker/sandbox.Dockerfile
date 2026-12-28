# Build: docker build -t pramana-sandbox:latest -f docker/sandbox.Dockerfile .
# Minimal non-root sandbox for Tier-1 Docker Hypothesis PBT witnesses.
# Run with no network, read-only rootfs, dropped capabilities, and resource limits
# (see modules/code_witness.py::build_docker_command).
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --system sandbox \
    && useradd --system --gid sandbox --create-home --home-dir /home/sandbox --shell /usr/sbin/nologin sandbox \
    && python -m pip install --no-cache-dir --no-deps \
        pytest==9.2.0 \
        hypothesis==6.179.0 \
        iniconfig==2.3.1 \
        packaging==26.4 \
        pluggy==1.7.0 \
        pygments==2.21.1 \
        sortedcontainers==2.4.0

WORKDIR /work
USER sandbox

CMD ["pytest", "-q"]
