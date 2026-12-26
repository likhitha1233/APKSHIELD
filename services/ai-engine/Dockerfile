# APKShield AI Engine -- Part A
FROM python:3.12-slim

# JADX needs a JVM; keep it minimal
RUN apt-get update && apt-get install -y --no-install-recommends \
    openjdk-17-jre-headless curl unzip \
    && rm -rf /var/lib/apt/lists/*

# Pin to the version verified during development (v1.5.6) -- bump deliberately.
ARG JADX_VERSION=1.5.6
RUN curl -sL -o /tmp/jadx.zip \
    https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip \
    && mkdir -p /opt/jadx && unzip -q /tmp/jadx.zip -d /opt/jadx \
    && chmod +x /opt/jadx/bin/jadx && rm /tmp/jadx.zip

ENV JADX_BINARY=/opt/jadx/bin/jadx

# Non-root user -- decompilation of untrusted APKs must never run as root.
RUN useradd -m -u 1000 apkshield
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/

# Input mount is read-only in docker-compose; this dir is where the
# orchestrator's shared volume exposes apk_storage_path.
RUN mkdir -p /data/apks /data/threat-intel /tmp/apkshield-jadx \
    && chown -R apkshield:apkshield /app /data /tmp/apkshield-jadx

USER apkshield
EXPOSE 8001

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8001"]
