# Build: docker build -t pramana-codeql-sandbox:latest -f docker/codeql-sandbox.Dockerfile .
# Hardened non-root CodeQL sandbox for Tier-2 SARIF analysis.
# Run without network, with a read-only rootfs, dropped capabilities, and bounded
# CPU/memory/PIDs (see modules/code_witness.py::build_codeql_docker_command).
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

ARG CODEQL_VERSION=2.27.7
ARG CODEQL_LINUX64_SHA256=f325d37889af1cc74222b40cf6e2fd4c399dde5b93783ddda8c268165823901f

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp

RUN CODEQL_VERSION=${CODEQL_VERSION} CODEQL_LINUX64_SHA256=${CODEQL_LINUX64_SHA256} python - <<'PY'
import hashlib
import os
import pathlib
import stat
import urllib.request
import zipfile

version = os.environ["CODEQL_VERSION"]
expected = os.environ["CODEQL_LINUX64_SHA256"]
url = (
    "https://github.com/github/codeql-cli-binaries/releases/download/"
    f"v{version}/codeql-linux64.zip"
)
archive = pathlib.Path("/tmp/codeql-linux64.zip")
digest = hashlib.sha256()
with urllib.request.urlopen(url, timeout=300) as response, archive.open("wb") as out:
    while chunk := response.read(1024 * 1024):
        out.write(chunk)
        digest.update(chunk)
if digest.hexdigest() != expected:
    raise SystemExit(f"CodeQL checksum mismatch: {digest.hexdigest()} != {expected}")

with zipfile.ZipFile(archive) as bundle:
    for info in bundle.infolist():
        target = pathlib.Path(bundle.extract(info, "/opt"))
        mode = (info.external_attr >> 16) & 0o177777
        if mode:
            if stat.S_ISLNK(mode):
                if target.exists() or target.is_symlink():
                    target.unlink()
                os.symlink(bundle.read(info).decode("utf-8"), target)
            else:
                os.chmod(target, stat.S_IMODE(mode))
archive.unlink()
PY

RUN ln -s /opt/codeql/codeql /usr/local/bin/codeql

# The CLI archive omits the standard query packs, so fetch the exact packs pinned
# for CodeQL v2.27.7 from GHCR and verify their content digests before extracting.
ARG CODEQL_PYTHON_QUERIES_VERSION=1.9.2
ARG CODEQL_PYTHON_QUERIES_SHA256=4eab2fcd5720edd69ab1f2155ce665531f408c99939272bd2d929255395fa4ca
ARG CODEQL_JAVASCRIPT_QUERIES_VERSION=2.5.2
ARG CODEQL_JAVASCRIPT_QUERIES_SHA256=46ad444ffb94d26337e91ee3a4f28ed563afb4a9ef8ec079649d2107a60c10a6
RUN CODEQL_PYTHON_QUERIES_VERSION=${CODEQL_PYTHON_QUERIES_VERSION} \
    CODEQL_PYTHON_QUERIES_SHA256=${CODEQL_PYTHON_QUERIES_SHA256} \
    CODEQL_JAVASCRIPT_QUERIES_VERSION=${CODEQL_JAVASCRIPT_QUERIES_VERSION} \
    CODEQL_JAVASCRIPT_QUERIES_SHA256=${CODEQL_JAVASCRIPT_QUERIES_SHA256} \
    python - <<'PY'
import hashlib
import json
import os
import pathlib
import tarfile
import urllib.error
import urllib.parse
import urllib.request

packs = [
    (
        "codeql/python-queries",
        os.environ["CODEQL_PYTHON_QUERIES_VERSION"],
        os.environ["CODEQL_PYTHON_QUERIES_SHA256"],
    ),
    (
        "codeql/javascript-queries",
        os.environ["CODEQL_JAVASCRIPT_QUERIES_VERSION"],
        os.environ["CODEQL_JAVASCRIPT_QUERIES_SHA256"],
    ),
]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


opener = urllib.request.build_opener(NoRedirect)


def fetch(url, headers=None, max_redirects=8):
    headers = dict(headers or {})
    origin = urllib.parse.urlsplit(url).netloc
    for _ in range(max_redirects):
        try:
            return opener.open(urllib.request.Request(url, headers=headers), timeout=300)
        except urllib.error.HTTPError as exc:
            location = exc.headers.get("Location")
            if exc.code not in (301, 302, 303, 307, 308) or not location:
                raise
            next_url = urllib.parse.urljoin(url, location)
            if urllib.parse.urlsplit(next_url).netloc != origin:
                headers.pop("Authorization", None)
            url = next_url
    raise RuntimeError(f"too many redirects while fetching {url}")


for repo, version, expected in packs:
    token_query = urllib.parse.urlencode(
        {"service": "ghcr.io", "scope": f"repository:{repo}:pull"}
    )
    with fetch(f"https://ghcr.io/token?{token_query}") as response:
        token = json.load(response)["token"]
    archive = pathlib.Path("/tmp") / f"{repo.replace('/', '-')}.tar.gz"
    digest = hashlib.sha256()
    with fetch(
        f"https://ghcr.io/v2/{repo}/blobs/sha256:{expected}",
        {"Authorization": f"Bearer {token}"},
    ) as response, archive.open("wb") as out:
        while chunk := response.read(1024 * 256):
            out.write(chunk)
            digest.update(chunk)
    if digest.hexdigest() != expected:
        raise SystemExit(f"CodeQL query pack checksum mismatch for {repo}@{version}")
    destination = pathlib.Path("/opt/codeql/qlpacks") / repo / version
    destination.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "r:gz") as bundle:
        bundle.extractall(destination, filter="data")
    archive.unlink()
PY

# Tarballs can carry mode-0600 files (notably precompiled .qlx query plans). Make
# the packs world-readable so the non-root sandbox user can load precompiled plans.
RUN chmod -R a+rX /opt/codeql/qlpacks

RUN groupadd --system sandbox \
    && useradd --system --gid sandbox --create-home --home-dir /home/sandbox --shell /usr/sbin/nologin sandbox

WORKDIR /work
USER sandbox

CMD ["codeql", "--version"]
