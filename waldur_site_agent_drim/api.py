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

    def pending(self) -> list[dict[str, Any]]:
        """Operations waiting for this agent; fetching them claims them (§9.2)."""
        response = self.client.get(
            "infosystem-dr-operations/",
            params={"executor": "agent", "state": ["PENDING", "RUNNING", "WAITING_INPUT"]},
        )
        response.raise_for_status()
        return response.json()

    def command(self, uuid: str) -> dict[str, Any]:
        """The operation as a DR service executes it."""
        response = self.client.get(f"infosystem-dr-operations/{uuid}/command/")
        response.raise_for_status()
        return response.json()

    def post_event(self, uuid: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Report one event; the answer says whether it applied.

        Retried when Waldur cannot be reached or answers 5xx: Waldur ignores
        an event whose ``seq`` it already has, so a retry never applies twice,
        and an hour-long capture does not fail on a restart of the API.
        """
        for attempt in range(POST_ATTEMPTS):
            try:
                response = self.client.post(
                    f"infosystem-dr-operations/{uuid}/events/", json=payload
                )
                if response.status_code < 500:  # noqa: PLR2004
                    response.raise_for_status()
                    return response.json()
                error: Exception = httpx.HTTPStatusError(
                    f"{response.status_code}", request=response.request, response=response
                )
            except httpx.TransportError as e:
                error = e
            if attempt + 1 == POST_ATTEMPTS:
                raise error
            delay = min(60, 2 ** (attempt + 1))
            logger.warning("Posting event %s failed (%s); retrying in %ss", payload["seq"], error, delay)
            time.sleep(delay)
        msg = "unreachable"
        raise RuntimeError(msg)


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
