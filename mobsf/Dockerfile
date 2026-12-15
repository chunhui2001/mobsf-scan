# Base image
FROM python:3.13-slim-bookworm

LABEL \
    name="MobSF" \
    author="Ajin Abraham <ajin25@gmail.com>" \
    maintainer="Ajin Abraham <ajin25@gmail.com>" \
    description="Mobile Security Framework (MobSF) is an automated, all-in-one mobile application (Android/iOS/Windows) pen-testing, malware analysis and security assessment framework capable of performing static and dynamic analysis."

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=en_US.UTF-8 \
    LANGUAGE=en_US:en \
    LC_ALL=en_US.UTF-8 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONFAULTHANDLER=1 \
    MOBSF_USER=mobsf \
    USER_ID=9901 \
    MOBSF_PLATFORM=docker \
    MOBSF_ADB_BINARY=/usr/bin/adb \
    JAVA_HOME=/jdk-27.0.1.1 \
    JAVA_TOOL_OPTIONS=-XX:-UseBASE64Intrinsics \
    PATH=/jdk-27.0.1.1/bin:/root/.local/bin:$PATH
# DJANGO_SUPERUSER_* must NOT be baked into the image (scanner alert).
# Pass them at runtime via compose env_file (.env) or -e.

ARG TARGETPLATFORM

# Create mobsf user and install system/Python dependencies in a single layer.
# MOBSF_DEPS_CACHE + BuildKit cache mount keep JDK/JADX tarballs across rebuilds.
ENV MOBSF_DEPS_CACHE=/var/cache/mobsf-deps
COPY scripts/dependencies.sh mobsf/MobSF/tools_download.py pyproject.toml poetry.lock ./
RUN --mount=type=cache,id=mobsf-deps,target=/var/cache/mobsf-deps \
    groupadd --gid $USER_ID $MOBSF_USER && \
    useradd $MOBSF_USER --uid $USER_ID --gid $MOBSF_USER --create-home --home-dir /home/mobsf --shell /bin/false && \
    apt-get update -y && \
    apt-get upgrade -y && \
    apt-get install -y --no-install-recommends \
        android-sdk-build-tools \
        android-tools-adb \
        build-essential \
        curl \
        git \
        locales \
        python3-dev \
        sqlite3 \
        unzip \
        wget && \
    echo "en_US.UTF-8 UTF-8" > /etc/locale.gen && \
    locale-gen en_US.UTF-8 && \
    update-locale LANG=en_US.UTF-8 && \
    ./dependencies.sh && \
    python3 -m pip install --no-cache-dir poetry && \
    poetry config virtualenvs.create false && \
    poetry install --only main --no-root --no-interaction --no-ansi && \
    poetry cache clear . --all --no-interaction && \
    python3 -m pip uninstall -y poetry poetry-core && \
    rm -f pyproject.toml poetry.lock && \
    chown -R $USER_ID:$USER_ID /home/mobsf && \
    apt-get remove --purge -y \
        build-essential \
        git \
        python3-dev \
        wget && \
    apt-get autoremove --purge -y && \
    apt-get clean -y && \
    rm -rf /var/lib/apt/lists/* /tmp/* /root/.cache /root/.local

# Native aapt2 for arm64 (bundletool ships amd64-only aapt2). Keep this layer
# BEFORE copying app sources so routine code rebuilds reuse the cached binary.
ARG AAPT2_ARM64_URL=https://github.com/Commit451/android-arm-build-tools/releases/download/platform-tools-37.0.0/aapt2
RUN --mount=type=cache,id=mobsf-aapt2,target=/var/cache/mobsf-aapt2 \
    if [ "$(uname -m)" = "aarch64" ]; then \
      if [ ! -s /var/cache/mobsf-aapt2/aapt2 ]; then \
        curl -fsSL -o /var/cache/mobsf-aapt2/aapt2 "${AAPT2_ARM64_URL}"; \
      fi && \
      cp /var/cache/mobsf-aapt2/aapt2 /usr/local/bin/aapt2 && \
      chmod 755 /usr/local/bin/aapt2 ; \
    fi
ENV MOBSF_AAPT2_BINARY=/usr/local/bin/aapt2

# Copy application source with final ownership to avoid a duplicate chown layer
WORKDIR /home/mobsf/Mobile-Security-Framework-MobSF
COPY --chown=$USER_ID:$USER_ID manage.py pyproject.toml ./
COPY --chown=$USER_ID:$USER_ID mobsf ./mobsf
COPY --chown=$USER_ID:$USER_ID scripts ./scripts

HEALTHCHECK CMD curl --fail http://localhost:8000/login/ || exit 1

# Expose MobSF Port and Proxy Port
EXPOSE 8000 1337

# Switch to mobsf user
USER $MOBSF_USER

# Run MobSF
CMD ["/home/mobsf/Mobile-Security-Framework-MobSF/scripts/entrypoint.sh"]
