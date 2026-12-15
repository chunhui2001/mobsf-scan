#!/bin/bash
set -e

JDK_FILE=openjdk-27.0.1.1_linux-x64_bin.tar.gz
JDK_SHA256=82172b79a4e4a8546e2538c525b63e020f419922a5d30f9873bbb832ce95637b
JDK_FILE_ARM=openjdk-27.0.1.1_linux-aarch64_bin.tar.gz
JDK_SHA256_ARM=7b851f4cdf55ce48dc33584349177aa271df0bbd0ff5711a6e7fcd812ef5a90a

# Persistent download cache (BuildKit --mount=type=cache in Docker)
DEPS_CACHE="${MOBSF_DEPS_CACHE:-/var/cache/mobsf-deps}"
mkdir -p "${DEPS_CACHE}"

# For apktool
mkdir -p /home/mobsf/.local/share/apktool/framework

if [ "$TARGETPLATFORM" == "linux/arm64" ]
then
    JDK_FILE=$JDK_FILE_ARM
    JDK_SHA256=$JDK_SHA256_ARM
fi

echo "Target platform identified as $TARGETPLATFORM"
JDK_URL="https://download.java.net/java/GA/jdk27.0.1.1/c3a705caf5044be8aa0b09e62be69b20/4/GPL/${JDK_FILE}"

# Install OpenJDK (reuse cache when present and checksum matches)
CACHED_JDK="${DEPS_CACHE}/${JDK_FILE}"
echo "Installing $JDK_FILE ..."
if [ -s "${CACHED_JDK}" ] && echo "${JDK_SHA256}  ${CACHED_JDK}" | sha256sum -c -; then
    echo "Using cached ${JDK_FILE}"
else
    echo "Downloading ${JDK_FILE} ..."
    wget --quiet -O "${CACHED_JDK}" "${JDK_URL}"
    echo "${JDK_SHA256}  ${CACHED_JDK}" | sha256sum -c -
fi
tar zxf "${CACHED_JDK}"

# Install JADX
python3 tools_download.py /home/mobsf/.MobSF
rm tools_download.py

# Delete script
rm $0
