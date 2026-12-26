FROM python:3.11-slim

WORKDIR /app

# Install system dependencies for Frida + ADB (device/emulator control) +
# libxml2/libxslt (androguard's manifest parser, used as the aapt fallback
# in device_manager.get_package_name())
RUN apt-get update && apt-get install -y \
    wget \
    gnupg2 \
    python3-dev \
    android-tools-adb \
    libxml2-dev \
    libxslt1-dev \
    && rm -rf /var/lib/apt/lists/*

# Install Frida tools
RUN pip install frida frida-tools

# Copy requirements and install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY app/ ./app/
COPY frida_hooks/ ./frida_hooks/

# Create data directories
RUN mkdir -p /data/apks /tmp/sandbox

# Expose port
EXPOSE 8002

# Run the application
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8002"]
