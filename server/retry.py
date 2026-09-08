"""Retry logic with exponential backoff for external API calls."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from typing import TypeVar

import httpx

logger = logging.getLogger("cybershield")

T = TypeVar("T")

MAX_RETRIES = 3
INITIAL_BACKOFF = 1.0
MAX_BACKOFF = 10.0


async def retry_async(
    func: Callable,
    *args,
    max_retries: int = MAX_RETRIES,
    initial_backoff: float = INITIAL_BACKOFF,
    **kwargs,
) -> httpx.Response | None:
    """Execute an async HTTP call with exponential backoff retry."""
    last_error = None
    backoff = initial_backoff

    for attempt in range(max_retries + 1):
        try:
            response = await func(*args, **kwargs)
            if response.status_code < 500:
                return response
            last_error = httpx.HTTPStatusError(
                f"Server error: {response.status_code}",
                request=response.request,
                response=response,
            )
        except (httpx.TimeoutException, httpx.ConnectError, httpx.ReadError) as exc:
            last_error = exc
            logger.warning("Attempt %d/%d failed: %s", attempt + 1, max_retries + 1, exc)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Unexpected error on attempt %d/%d: %s", attempt + 1, max_retries + 1, exc)
            return None

        if attempt < max_retries:
            await asyncio.sleep(min(backoff, MAX_BACKOFF))
            backoff *= 2

    if last_error:
        logger.error("All %d retry attempts exhausted: %s", max_retries + 1, last_error)
    return None


def retry_sync(
    func: Callable,
    *args,
    max_retries: int = MAX_RETRIES,
    initial_backoff: float = INITIAL_BACKOFF,
    **kwargs,
) -> httpx.Response | None:
    """Execute a sync HTTP call with exponential backoff retry."""
    import time

    last_error = None
    backoff = initial_backoff

    for attempt in range(max_retries + 1):
        try:
            response = func(*args, **kwargs)
            if response.status_code < 500:
                return response
            last_error = httpx.HTTPStatusError(
                f"Server error: {response.status_code}",
                request=response.request,
                response=response,
            )
        except (httpx.TimeoutException, httpx.ConnectError, httpx.ReadError) as exc:
            last_error = exc
            logger.warning("Attempt %d/%d failed: %s", attempt + 1, max_retries + 1, exc)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Unexpected error on attempt %d/%d: %s", attempt + 1, max_retries + 1, exc)
            return None

        if attempt < max_retries:
            time.sleep(min(backoff, MAX_BACKOFF))
            backoff *= 2

    if last_error:
        logger.error("All %d retry attempts exhausted: %s", max_retries + 1, last_error)
    return None
