"""Session-wide test isolation - resets global state before test session."""

import os
import sys

# Ensure the server package is importable
# pytest adds the test directory to sys.path, but we need server.main
_project = os.path.dirname(os.path.abspath(__file__))
if _project not in sys.path:
    sys.path.insert(0, _project)

# Also add parent directory
_parent = os.path.dirname(_project)
if _parent not in sys.path:
    sys.path.insert(0, _parent)

# Delay the import until after pytest has set up its environment
# We'll use pytest_sessionstart instead of top-level import


def pytest_sessionstart(session):
    """Reset rate limiter and other global state at session start."""
    # Import server.main only after path is configured
    try:
        from server.main import _cleanup_counter, request_counts
        # Clear the rate limiter state
        if isinstance(request_counts, dict):
            request_counts.clear()
        if isinstance(_cleanup_counter, int):
            _cleanup_counter = 0
    except (ImportError, AttributeError):
        pass