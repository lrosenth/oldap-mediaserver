# syntax=docker/dockerfile:1.6

# --- Stage 1: export Python deps from Poetry (runs on a stable Python version) ---
# IMPORTANT: This Dockerfile expects the *build context* to be the repository root
# (the directory that contains `pyproject.toml` / `poetry.lock`).
# `mediaserver/Dockerfile.dockerignore` keeps that root context limited to the
# dependency manifests and the media helper source files.
# Build from repo root like:
#   docker build -f mediaserver/Dockerfile -t <tag> .
FROM python:3.12-slim AS requirements

WORKDIR /build

# Only needed to run `poetry export` during build
RUN pip install --no-cache-dir "poetry>=2" "poetry-plugin-export>=1.8"

# Copy only the dependency manifests first (maximizes Docker layer cache hits)
COPY pyproject.toml poetry.lock ./

# Export runtime deps only
RUN poetry export --only main -f requirements.txt --without-hashes -o requirements.txt \
 && awk 'BEGIN{IGNORECASE=1} !/^virtualenv==/ && !/^poetry==/ && !/^poetry-core==/ && !/^poetry-plugin-export==/ {print}' requirements.txt > requirements.runtime.txt \
 && mv requirements.runtime.txt requirements.txt

# Copy only the architecture-neutral veraPDF application from the official,
# production-tagged image. The final stage supplies its native Debian JRE.
FROM --platform=linux/amd64 verapdf/cli:v1.30.2@sha256:d5ee329657cf9bc4b2400392dd54c7d0a0ce9980ff6fa2da5590eebeec007cdb AS verapdf


# Build the official Grok tools on each target architecture. Same codec version
# as SIPI-2; CPU feature selection remains portable (no -march=native).
FROM python:3.14-slim AS grok
RUN apt-get update && apt-get install -y --no-install-recommends \
    g++ cmake ninja-build pkg-config libtiff-dev libpng-dev libjpeg62-turbo-dev \
 && rm -rf /var/lib/apt/lists/*
COPY mediaserver/grok/fetch_sources.py /fetch_sources.py
RUN python /fetch_sources.py
RUN cmake -S /src -B /build -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/grok \
    -DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_INSTALL_RPATH=/opt/grok/lib \
    -DBUILD_SHARED_LIBS=ON -DGRK_BUILD_CODEC=ON \
    -DGRK_BUILD_CORE_EXAMPLES=OFF -DGRK_BUILD_CODEC_EXAMPLES=OFF \
    -DGRK_BUILD_CORE_SWIG_BINDINGS=OFF -DGRK_BUILD_PLUGIN_LOADER=OFF \
    -DGRK_BUILD_LIBPNG=OFF -DGRK_BUILD_LIBTIFF=OFF -DGRK_BUILD_JPEG=OFF \
    -DGRK_ENABLE_LIBCURL=OFF -DBUILD_TESTING=OFF -DCARGO_EXECUTABLE=OFF \
 && cmake --build /build --parallel 4 \
 && cmake --install /build --component Libraries \
 && cmake --install /build --component Applications

# Retain licenses for statically linked bundled Little CMS and checksum-pinned fmt.
RUN mkdir -p /opt/grok/licenses/lcms2 /opt/grok/licenses/fmt \
 && cp /src/thirdparty/liblcms2/LICENSE /opt/grok/licenses/lcms2/ \
 && cp /build/_deps/fmt-src/LICENSE /opt/grok/licenses/fmt/ \
 && cp /src/src/include/spdlog/cmake/fmtlib.cmake /opt/grok/licenses/fmt/

# Install integrity-locked GLB validation and preview dependencies without
# lifecycle scripts. Check the native image decoder on each target platform.
FROM node:22-bookworm-slim AS glb
WORKDIR /validator
COPY mediaserver/package.json mediaserver/package-lock.json ./
RUN npm ci --ignore-scripts --omit=dev --no-audit --no-fund

# --- Final runtime image ---
FROM python:3.14-slim

ARG MEDIAHELPER_VERSION

LABEL org.opencontainers.image.title="OLDAP Mediahelper"
LABEL org.opencontainers.image.description="Upload and asset authorization service for OLDAP media"
LABEL org.opencontainers.image.version="${MEDIAHELPER_VERSION}"

WORKDIR /app

# System deps
# - libvips42 + libheif/libde265: pyvips image processing with HEIF/HEIC decoding
# - ffmpeg: audio/video conversions
# - poppler-utils: first-page rendering for PDF thumbnails via pdf2image
# Add a couple of apt retries (helps with flaky mirrors)
RUN apt-get update -o Acquire::Retries=5 \
 && apt-get install -y --no-install-recommends \
      libvips42 \
      libgomp1 \
      libheif1 \
      libheif-plugin-libde265 \
      ffmpeg \
      poppler-utils \
      qpdf \
      libseccomp2 \
      default-jre-headless \
 && rm -rf /var/lib/apt/lists/*

# The API-aware worker stays root only so its spawned parser child can enter a
# fixed different UID/GID. The child receives no credentials and cannot regain
# privileges after its seccomp boundary is active.
RUN groupadd --system --gid 65532 oldap-parser \
 && useradd --system --uid 65532 --gid 65532 --no-create-home \
      --home-dir /nonexistent --shell /usr/sbin/nologin oldap-parser

COPY --from=grok /opt/grok /opt/grok
ENV PATH="/opt/grok/bin:${PATH}"

COPY --from=verapdf /opt/verapdf /opt/verapdf
RUN ln -s /opt/verapdf/verapdf /usr/local/bin/verapdf

# Python deps (installed via pip from exported requirements)
COPY --from=requirements /build/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY --from=glb /usr/local/bin/node /usr/local/bin/node
COPY --from=glb /validator/node_modules /app/node_modules
RUN node -e 'require("gltf-validator"); require("sharp"); require("@gltf-transform/extensions")'

# Your Flask app (mediaserver is a subdir; paths are relative to repo-root build context)
COPY mediaserver/app.py /app/app.py
COPY mediaserver/config.py /app/config.py
COPY mediaserver/derivatives.py /app/derivatives.py
COPY mediaserver/image_normalization.py /app/image_normalization.py
COPY mediaserver/export_sources.py /app/export_sources.py
COPY mediaserver/export_artifacts.py /app/export_artifacts.py
COPY mediaserver/export_service.py /app/export_service.py
COPY mediaserver/export_worker.py /app/export_worker.py
COPY mediaserver/ingest_auth.py /app/ingest_auth.py
COPY mediaserver/ingest_callback.py /app/ingest_callback.py
COPY mediaserver/import_records.py /app/import_records.py
COPY mediaserver/import_assets.py /app/import_assets.py
COPY mediaserver/content_validation.py /app/content_validation.py
COPY mediaserver/ingest_service.py /app/ingest_service.py
COPY mediaserver/ingest_worker.py /app/ingest_worker.py
COPY mediaserver/parser_sandbox.py /app/parser_sandbox.py
COPY mediaserver/media.py /app/media.py
COPY mediaserver/model_validation.py /app/model_validation.py
COPY mediaserver/spz_validation.py /app/spz_validation.py
COPY mediaserver/spz_preview.py /app/spz_preview.py
COPY mediaserver/model_preview.py /app/model_preview.py
COPY mediaserver/render_glb.cjs /app/render_glb.cjs
COPY mediaserver/validate_glb.cjs /app/validate_glb.cjs
COPY mediaserver/mobile_staging.py /app/mobile_staging.py
COPY mediaserver/mobile_media_assets.py /app/mobile_media_assets.py
COPY mediaserver/mobile_media_commit.py /app/mobile_media_commit.py
COPY mediaserver/mobile_media_lifecycle.py /app/mobile_media_lifecycle.py
COPY mediaserver/mobile_upload_domain.py /app/mobile_upload_domain.py
COPY mediaserver/mobile_upload_registry.py /app/mobile_upload_registry.py
COPY mediaserver/mobile_upload_routes.py /app/mobile_upload_routes.py
COPY mediaserver/mobile_upload_worker.py /app/mobile_upload_worker.py
COPY mediaserver/oldap_client.py /app/oldap_client.py
COPY mediaserver/quarantine.py /app/quarantine.py
COPY mediaserver/storage.py /app/storage.py
COPY mediaserver/storage_capacity.py /app/storage_capacity.py
COPY mediaserver/zip_validation.py /app/zip_validation.py
COPY mediaserver/validation_documents.py /app/validation_documents.py
COPY mediaserver/__init__.py /app/__init__.py
COPY mediaserver/VERSION /app/VERSION

ENV FLASK_ENV=production
ENV PYTHONUNBUFFERED=1
ENV MEDIAHELPER_VERSION="${MEDIAHELPER_VERSION}"

EXPOSE 8000

# Default command (can be overridden in docker-compose.yml for env-specific tuning)
CMD ["gunicorn", "-b", "0.0.0.0:8000", "app:app"]
