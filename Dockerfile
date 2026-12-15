# syntax=docker/dockerfile:1
# Keep this profile on linux/amd64 until package and smoke-test evidence covers other architectures.
FROM python:3.15.3-alpine3.25@sha256:33739afe4a33b86553ae44e38e31b4b587186adadc77d8199a24207188f77a3b AS patched

# Use only the signed Alpine v3.25 stable repository and exact package revisions.
# The base is Python 3.13.18; v3.25 supplies patched OpenSSL, SQLite and BusyBox.
RUN test "$(apk --print-arch)" = x86_64 \
    && apk add --no-cache --repository https://dl-cdn.alpinelinux.org/alpine/v3.25/main \
       'sqlite-libs=3.54.1-r0' \
       'busybox=1.38.0-r9' 'busybox-binsh=1.38.0-r9' 'ssl_client=1.38.0-r9' \
       'libcrypto3=3.5.10-r0' 'libssl3=3.5.10-r0' \
    && apk info -e 'sqlite-libs=3.54.1-r0' \
       'busybox=1.38.0-r9' 'busybox-binsh=1.38.0-r9' 'ssl_client=1.38.0-r9' \
       'libcrypto3=3.5.10-r0' 'libssl3=3.5.10-r0' \
    && python -c 'import sqlite3, ssl, sys, zlib; assert sys.version_info[:3] == (3, 15, 3), sys.version; assert sqlite3.sqlite_version_info >= (3, 54, 1); assert ssl.OPENSSL_VERSION.startswith("OpenSSL 3.5.10 "); assert zlib.ZLIB_VERSION; import shutil; assert shutil.which("sqlite3") is None'

FROM patched
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 RAG_PROFILE=production
WORKDIR /app
RUN addgroup -S -g 10001 appuser \
    && adduser -S -D -H -u 10001 -G appuser appuser \
    && install -d -o appuser -g appuser -m 0700 /var/lib/rag /run/rag-parser
# Upgrade the bootstrap installer from its independently hash-verified PyPI wheel.
RUN { \
      echo 'pip==26.3.1 --hash=sha256:5a08f47025d7d2502ca1434017098ba9ad26ab253cbfde8065aa4accc0d22afb'; \
      echo 'setuptools==84.2.1 --hash=sha256:ca140b45d5325a9478f880e351484f62fef15f336462e449ca0c03c873d589c2'; \
    } > /tmp/installer-requirements.txt \
    && python -m pip install --no-cache-dir --no-deps --only-binary=:all: --require-hashes -r /tmp/installer-requirements.txt \
    && rm /tmp/installer-requirements.txt \
    && python -m pip --version | grep -F 'pip 26.3.1' \
    && python -c 'import importlib.metadata as m; assert m.version("setuptools") == "84.2.1"'
COPY requirements-runtime.lock .
# The runtime invokes Python directly and never needs a shell or BusyBox applet.
# Remove the package family after all shell-based build steps have finished.
RUN python -m pip install --no-cache-dir --only-binary=:all: --require-hashes -r requirements-runtime.lock \
    && python -m pip check \
    && apk del --no-network --purge busybox busybox-binsh ssl_client \
    && apk info -e apk-tools \
    && ! apk info -e busybox \
    && ! apk info -e busybox-binsh \
    && ! apk info -e ssl_client \
    && test ! -e /bin/busybox \
    && test ! -e /bin/sh
COPY app/ app/
COPY identity_policy.py disaster_recovery.py document_source.py reference_ranking.py reference_answer.py auth_oidc.py pdf_worker.py pdf_transport.py pdf_daemon.py production_admin.py production_store.py production_runtime.py query_intent.py rag_service.py strict_json.py ./
USER 10001:10001
EXPOSE 8000
CMD ["uvicorn","app.api:app","--host","0.0.0.0","--port","8000","--workers","1","--http","h11","--lifespan","on","--no-proxy-headers","--no-access-log","--limit-concurrency","32","--timeout-keep-alive","5","--timeout-graceful-shutdown","20"]
