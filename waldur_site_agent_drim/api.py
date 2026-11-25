"""The DR operations endpoints of Waldur, as the agent's user sees them."""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timezone
from typing import Any

import httpx

logger = logging.getLogger(__name__)
POST_ATTEMPTS = 6
# Reads are retried longer: a deploy can keep the API answering 5xx for a
# while, and an operation must not fail because of it (about 4 minutes).
READ_ATTEMPTS = 8


class Unavailable(Exception):
    """Waldur did not answer (connection errors or 5xx) through every retry."""

PROTOCOL_VERSION = "1.0"


def authorization(token: str) -> str:
    """The Authorization header for a Waldur token.

    A personal access token (``w_…``, which can be limited to one infosystem
    and to the DR-service permissions) is a bearer token; a user's API token
    is sent as ``Token``.
    """
    return f"Bearer {token}" if token.startswith("w_") else f"Token {token}"


class WaldurDR:
    """Fetching operations, reading commands and posting events."""

    def __init__(self, api_url: str, token: str, verify: bool = True) -> None:
        """Connect to Waldur's API with a user token."""
        self.client = httpx.Client(
            base_url=api_url.rstrip("/") + "/",
            headers={"Authorization": authorization(token)},
            verify=verify,
            timeout=60,
        )

    def _send(self, method: str, url: str, attempts: int, **kwargs: Any) -> httpx.Response:
        """One request, retried with backoff while Waldur cannot be reached
        or answers 5xx; a 4xx is raised at once. The last error is raised
        when every attempt failed."""
        for attempt in range(attempts):
            try:
                response = self.client.request(method, url, **kwargs)
                if response.status_code < 500:  # noqa: PLR2004
                    response.raise_for_status()
                    return response
                error: Exception = httpx.HTTPStatusError(
                    f"{response.status_code}", request=response.request, response=response
                )
            except httpx.TransportError as e:
                error = e
            if attempt + 1 == attempts:
                raise error
            delay = min(60, 2 ** (attempt + 1))
            logger.warning("%s %s failed (%s); retrying in %ss", method, url, error, delay)
            time.sleep(delay)
        msg = "unreachable"
        raise RuntimeError(msg)

    def _read(self, url: str, **kwargs: Any) -> Any:
        try:
            return self._send("GET", url, READ_ATTEMPTS, **kwargs).json()
        except (httpx.TransportError, httpx.HTTPStatusError) as e:
            if isinstance(e, httpx.HTTPStatusError) and e.response.status_code < 500:  # noqa: PLR2004
                raise
            msg = f"Waldur is unavailable: {e}"
            raise Unavailable(msg) from e

    def pending(self) -> list[dict[str, Any]]:
        """Operations waiting for this agent; fetching them claims them (§9.2)."""
        return self._read(
            "infosystem-dr-operations/",
            params={"executor": "agent", "state": ["PENDING", "RUNNING", "WAITING_INPUT"]},
        )

    def command(self, uuid: str) -> dict[str, Any]:
        """The operation as a DR service executes it; retried while Waldur
        is briefly unavailable (``Unavailable`` once it stays so)."""
        return self._read(f"infosystem-dr-operations/{uuid}/command/")

    def post_event(self, uuid: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Report one event; the answer says whether it applied.

        Retried when Waldur cannot be reached or answers 5xx: Waldur ignores
        an event whose ``seq`` it already has, so a retry never applies twice,
        and an hour-long capture does not fail on a restart of the API.
        """
        return self._send(
            "POST", f"infosystem-dr-operations/{uuid}/events/", POST_ATTEMPTS, json=payload
        ).json()


class Emitter:
    """Numbers and posts the events of one operation."""

    def __init__(self, api: WaldurDR, task_id: str, last_seq: int = -1) -> None:
        """Continue numbering after ``last_seq``."""
        self.api, self.task_id, self.seq = api, task_id, last_seq
        # Disks report from several threads; numbering and posting stay in
        # one order, as Waldur ignores an event numbered below the last one.
        self.lock = threading.Lock()

    def __call__(self, event: str, **fields: Any) -> dict[str, Any]:
        """Post ``event`` with its fields."""
        with self.lock:
            self.seq += 1
            return self.api.post_event(
                self.task_id,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "taskId": self.task_id,
                    "seq": self.seq,
                    "event": event,
                    "emittedAt": datetime.now(timezone.utc).isoformat(),
                    **fields,
                },
            )
