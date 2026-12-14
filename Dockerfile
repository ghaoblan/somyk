# syntax=docker/dockerfile:1

FROM python:3.12-slim AS builder

WORKDIR /src

RUN python -m pip install --no-cache-dir --upgrade pip "setuptools>=68" wheel

COPY pyproject.toml README.md LICENSE NOTICE ./
COPY somyk/ somyk/

RUN python -m pip wheel --no-deps --no-build-isolation . -w /wheels


FROM python:3.12-slim

LABEL org.opencontainers.image.title="somyk-core" \
      org.opencontainers.image.description="Deterministic physiological data stream chaos fuzzer and real-time integrity guard" \
      org.opencontainers.image.version="0.3.0" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/ghaoblan/somyk"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY --from=builder /wheels /wheels
RUN python -m pip install --no-cache-dir --no-index --find-links=/wheels somyk-core \
    && rm -rf /wheels

RUN groupadd -r -g 10001 somyk \
    && useradd -r -u 10001 -g somyk -d /app -s /sbin/nologin somyk

WORKDIR /app
COPY samples/ samples/
COPY LICENSE NOTICE ./
RUN mkdir -p /app/artifacts && chown -R somyk:somyk /app

USER somyk

ENTRYPOINT ["somyk"]
CMD ["--help"]
