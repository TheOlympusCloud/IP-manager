"""A read-only client for IP Manager's REST API, version 1."""

from __future__ import annotations

import asyncio
from typing import Any

import aiohttp


class ApiError(Exception):
    """IP Manager could not be reached, or answered with an error."""


class AuthError(ApiError):
    """The token is wrong, expired or revoked, or lacks the read scope."""


class IpManagerApi:
    def __init__(self, session: aiohttp.ClientSession, url: str, token: str) -> None:
        self._session = session
        self._base = url.rstrip("/") + "/api/v1"
        self._headers = {"Authorization": f"Bearer {token}"}

    async def get(self, path: str) -> dict[str, Any]:
        """The JSON object at ``path``, such as ``/status``. Raises AuthError or ApiError."""
        try:
            async with asyncio.timeout(15):
                async with self._session.get(self._base + path, headers=self._headers) as r:
                    if r.status >= 400:  # IP Manager answers {"error": "…"}; a proxy in front may answer HTML
                        error = AuthError if r.status in (401, 403) else ApiError
                        raise error(f"{r.status} {(await r.text())[:200]}")
                    return await r.json()
        except (aiohttp.ClientError, TimeoutError, ValueError) as e:
            raise ApiError(str(e) or type(e).__name__) from e
