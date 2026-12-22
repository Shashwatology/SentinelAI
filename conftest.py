"""Test configuration.

Puts the repository root on ``sys.path`` and points the API at a throwaway
SQLite file so the suite never touches a real ``sentinel.db``.
"""

import os
import shutil
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

_TEMP_DIR = tempfile.mkdtemp(prefix="sentinelai-tests-")
os.environ.setdefault("SENTINEL_DB_URL", f"sqlite:///{Path(_TEMP_DIR) / 'sentinel.db'}")


def pytest_sessionfinish(session, exitstatus):
    shutil.rmtree(_TEMP_DIR, ignore_errors=True)
