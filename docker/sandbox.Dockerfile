# Starter sandbox image for executing untrusted candidate code / agent actions.
# Run containers without network access and with a read-only root filesystem:
#   docker run --rm --network none --read-only --tmpfs /tmp --memory 512m --cpus 1 --pids-limit 128 sandbox
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Create an unprivileged sandbox user (no login shell).
RUN groupadd --system sandbox \
    && useradd --system --gid sandbox --create-home --home-dir /home/sandbox --shell /usr/sbin/nologin sandbox

# Verification tooling used by code witnesses.
RUN python -m pip install --no-cache-dir "pytest>=8.0" "hypothesis>=6.100"

WORKDIR /sandbox
COPY --chown=sandbox:sandbox . /sandbox

USER sandbox

CMD ["pytest", "-q"]
