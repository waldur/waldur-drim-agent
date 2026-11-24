"""The DR operations endpoints of Waldur, as the agent's user sees them."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

PROTOCOL_VERSION = "1.0"


class WaldurDR:
    """Fetching operations, reading commands and posting events."""

    def __init__(self, api_url: str, token: str, verify: bool = True) -> None:
        """Connect to Waldur's API with a user token."""
        self.client = httpx.Client(
            base_url=api_url.rstrip("/") + "/",
            headers={"Authorization": f"Token {token}"},
            verify=verify,
            timeout=60,
        )

    def pending(self) -> list[dict[str, Any]]:
        """Operations waiting for this agent; fetching them claims them (§9.2)."""
        response = self.client.get(
            "infosystem-dr-operations/",
            params={"executor": "agent", "state": ["pending", "running"]},
        )
        response.raise_for_status()
        return response.json()

    def command(self, uuid: str) -> dict[str, Any]:
        """The operation as a DR service executes it."""
        response = self.client.get(f"infosystem-dr-operations/{uuid}/command/")
        response.raise_for_status()
        return response.json()

    def post_event(self, uuid: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Report one event; the answer says whether it applied."""
        response = self.client.post(f"infosystem-dr-operations/{uuid}/events/", json=payload)
        response.raise_for_status()
        return response.json()


class Emitter:
    """Numbers and posts the events of one operation."""

    def __init__(self, api: WaldurDR, task_id: str, last_seq: int = -1) -> None:
        """Continue numbering after ``last_seq``."""
        self.api, self.task_id, self.seq = api, task_id, last_seq

    def __call__(self, event: str, **fields: Any) -> dict[str, Any]:
        """Post ``event`` with its fields."""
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
