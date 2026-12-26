"""Storage path configuration.

Paths are read from environment variables at call time. Defaults use a
per-user temporary directory, so importing the app never touches /data and
never creates directories at import time.
"""

import os
import tempfile
from pathlib import Path


def _temp_default(*parts: str) -> Path:
    return Path(tempfile.gettempdir()) / "apkshield" / Path(*parts)


def apk_storage_path() -> Path:
    """Directory where uploaded APK files are stored (env: APK_STORAGE_PATH)."""
    value = os.getenv("APK_STORAGE_PATH")
    return Path(value) if value else _temp_default("apks")


def report_storage_path() -> Path:
    """Directory where generated reports are stored (env: REPORT_STORAGE_PATH)."""
    value = os.getenv("REPORT_STORAGE_PATH")
    return Path(value) if value else _temp_default("reports")
