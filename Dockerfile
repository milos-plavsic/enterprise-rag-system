# Build dependencies in the development image; ship only the minimal runtime image.
FROM cgr.dev/chainguard/python:latest-dev@sha256:debc96cee31cdff9b5b26fb8cc95c5bf7ebcd3ed13ec8f4f04d010ade64ef4e6 AS build
USER root
ENV VIRTUAL_ENV=/opt/venv
ENV PATH="/opt/venv/bin:$PATH"
WORKDIR /app

RUN python -m venv /opt/venv
COPY requirements-runtime.lock .
RUN python -m pip install --no-cache-dir --only-binary=:all: --require-hashes -r requirements-runtime.lock \
    && python -m pip check \
    && python -m pip uninstall -y pip setuptools \
    && python -c 'import importlib.metadata as m; installed = {d.metadata["Name"].lower() for d in m.distributions()}; assert not ({"pip", "setuptools"} & installed)'

COPY app/ app/
COPY identity_policy.py disaster_recovery.py document_source.py reference_ranking.py reference_answer.py auth_oidc.py pdf_worker.py pdf_transport.py pdf_daemon.py production_admin.py production_store.py production_runtime.py query_intent.py rag_service.py strict_json.py ./
COPY scripts/apply_cpython_http_client_patch.py ./scripts/apply_cpython_http_client_patch.py
RUN mkdir -p /opt/stdlib-patches/http \
    && cp -a "$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')/http/." /opt/stdlib-patches/http/ \
    && python -c 'from pathlib import Path; import shutil; root=Path("/opt/stdlib-patches/http"); caches=sorted(root.rglob("__pycache__"), key=lambda p: len(p.parts), reverse=True); [shutil.rmtree(p) for p in caches]; [p.unlink() for suffix in ("*.pyc", "*.pyo") for p in root.rglob(suffix)]' \
    && python scripts/apply_cpython_http_client_patch.py \
       /opt/stdlib-patches/http/client.py /opt/stdlib-patches/http/client.py \
    && PYTHONPATH=/opt/stdlib-patches python -B -c 'import http.client, pathlib; module=pathlib.Path(http.client.__file__).resolve(); code=http.client.HTTPResponse.begin.__code__; assert module == pathlib.Path("/opt/stdlib-patches/http/client.py").resolve(), module; assert "get_all" in code.co_names and "split" in code.co_names, code.co_names; assert "lengths_csv" in module.read_text(encoding="utf-8"); assert not list(module.parent.rglob("*.pyc"))'
RUN mkdir -p /var/lib/rag /run/rag-parser \
    && chmod 0700 /var/lib/rag /run/rag-parser \
    && chown -R 65532:65532 /opt/venv /app /var/lib/rag /run/rag-parser

FROM cgr.dev/chainguard/python:latest@sha256:dd08a27c51a87d7a29f8c77c7795828a97f642bcd230359419e8e7e46ca1a2fd AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 RAG_PROFILE=production
ENV VIRTUAL_ENV=/opt/venv
ENV PATH="/opt/venv/bin:/usr/bin:/bin"
ENV PYTHONPATH=/opt/stdlib-patches LANG=C.UTF-8 LC_ALL=C.UTF-8
WORKDIR /app
COPY --from=build --chown=65532:65532 /opt/venv /opt/venv
COPY --from=build --chown=65532:65532 /opt/stdlib-patches /opt/stdlib-patches
COPY --from=build --chown=65532:65532 /app /app
COPY --from=build --chown=65532:65532 /var/lib/rag /var/lib/rag
COPY --from=build --chown=65532:65532 /run/rag-parser /run/rag-parser
USER 65532:65532
EXPOSE 8000
ENTRYPOINT []
CMD ["/opt/venv/bin/python","-m","uvicorn","app.api:app","--host","0.0.0.0","--port","8000","--workers","1","--http","h11","--lifespan","on","--no-proxy-headers","--no-access-log","--limit-concurrency","32","--timeout-keep-alive","5","--timeout-graceful-shutdown","20"]
