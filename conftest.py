"""Test isolation helpers - ensures server modules resolve cleanly from repo root."""

import os
import sys

_project_root = os.path.dirname(os.path.abspath(__file__))
_server_dir = os.path.join(_project_root, "server")

for _p in (_server_dir, _project_root):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from server.main import _CLEANUP_INTERVAL, _cleanup_counter, app, request_counts  # noqa: E402,F401


def reset_rate_limiter():
    """Reset the global rate limiter state to prevent cross-test contamination."""
    global _cleanup_counter
    request_counts.clear()
    _cleanup_counter = 0


def pytest_configure(config):
    """Reset rate limiter at the start of the test session."""
    reset_rate_limiter()
