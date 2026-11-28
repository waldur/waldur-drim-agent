"""Why an operation failed, in words that may cross to Waldur (§9.5, §9.7).

A ``failed`` or ``aborted`` event carries, in its ``detail``, an enumerated
``cause``, references to the manifest (``component``, ``artifact``,
``gate``, ``profile``), the kind of cloud ``resource`` and quota ``limit``
involved, and an ``incident``: ``<first 8 of the task>-<counter>``. The
exception itself, with its message and traceback, goes only to the agent's
log at ERROR under the same incident, so an operator can find it; its text
never reaches Waldur, since it can name hosts, addresses and ids.

``classify`` maps every exception the agent meets to (reasonCode, cause,
references), in one place.
"""

from __future__ import annotations

import itertools
import logging
import re
import threading
from typing import Any, Optional

REASON_CAUSES: dict[str, tuple[str, ...]] = {
    "precondition-failed": (
        "target-not-configured",
        "project-not-allowed",
        "store-mismatch",
        "store-not-configured",
        "profile-missing",
        "signing-key-missing",
        "schema-invalid",
        "dependency-cycle",
        "unsupported-operation",
        "startup-gate-refused",
        "startup-gate-failed",
        "probe-image-unusable",
        "flavor-unavailable",
        "package-missing",
    ),
    "validation-failed": (
        "index-mismatch",
        "index-identity-mismatch",
        "artifact-mismatch",
        "artifact-missing",
        "manifest-invalid",
    ),
    "storage-error": ("store-unreachable", "store-denied", "object-missing", "upload-failed"),
    "input-timeout": ("gate-timed-out",),
    "internal-error": (
        "cloud-api-error",
        "quota-exceeded",
        "boot-timeout",
        "boot-failed",
        "guest-unreachable",
        "image-upload-failed",
        "unexpected",
    ),
    "aborted": ("abort-requested", "interrupted", "operator-abort"),
}
CAUSES = {cause for causes in REASON_CAUSES.values() for cause in causes}
RESOURCES = ("compute", "volume", "image", "network", "store", "quota")
LIMITS = (
    "instances",
    "cores",
    "ram",
    "volumes",
    "gigabytes",
    "snapshots",
    "ports",
    "networks",
    "subnets",
    "routers",
    "floating-ips",
    "security-groups",
    "security-group-rules",
    "key-pairs",
)
DETAIL_KEYS = ("cause", "component", "artifact", "gate", "profile", "resource", "limit", "incident")
# A manifest name, package path, gate id, profile slug or enum value.
SAFE_VALUE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,254}$")
IPV4 = re.compile(r"\b\d{1,3}(\.\d{1,3}){3}\b")


class Failure(Exception):
    """An operation cannot go on; carries what may be said about why."""

    reason = "internal-error"
    cause = "unexpected"

    def __init__(self, message: str = "", cause: Optional[str] = None, **references: Any) -> None:
        """A message for the log only; the cause and references for the event."""
        super().__init__(message)
        if cause:
            self.cause = cause
        self.references = {k: v for k, v in references.items() if v is not None}


class Precondition(Failure):
    """The command cannot be executed as given."""

    reason = "precondition-failed"
    cause = "unsupported-operation"


class TargetUnusable(Precondition, LookupError):
    """The cloud lacks what the configuration or manifest names."""


class ValidationFailed(Failure):
    """The package is not what its index says."""

    reason = "validation-failed"
    cause = "artifact-mismatch"


class WaitFailed(Failure, RuntimeError):
    """A cloud resource went to an error state."""

    cause = "cloud-api-error"

    def __init__(self, message: str, resource: str) -> None:
        """Name the kind of resource."""
        super().__init__(message, resource=resource)


class WaitTimeout(WaitFailed, TimeoutError):
    """A cloud resource did not reach the wanted state in time."""


def resource_of(what: str) -> Optional[str]:
    """``server``, ``volume`` … at the start of a wait's description, as a resource kind."""
    word = (what or "").split(" ", 1)[0]
    return {"server": "compute", "volume": "volume", "snapshot": "volume", "image": "image"}.get(
        word
    )


# --- the incident ----------------------------------------------------------

_counter = itertools.count(1)
_lock = threading.Lock()


def incident(task_id: str) -> str:
    """``<first 8 of the task>-<4-digit counter>``, unique in this process."""
    with _lock:
        number = next(_counter)
    return f"{(task_id or 'none')[:8]}-{number % 10000:04d}"


# --- classifying -----------------------------------------------------------


def _openstack(error: Exception) -> Optional[tuple[str, str, dict[str, Any]]]:
    try:
        from openstack import exceptions  # noqa: PLC0415
    except ImportError:  # pragma: no cover
        return None
    if isinstance(error, exceptions.ResourceTimeout):
        return "internal-error", "cloud-api-error", {}
    if not isinstance(error, exceptions.SDKException):
        return None
    status = getattr(error, "status_code", None)
    text = f"{error} {getattr(error, 'details', '') or ''}".lower()
    resource = _service(str(getattr(error, "url", "") or ""))
    if status == 413 or (status in (403, 409) and ("quota" in text or "exceed" in text)):  # noqa: PLR2004
        limit = _limit(text)
        return "internal-error", "quota-exceeded", {"resource": resource or "quota", "limit": limit}
    return "internal-error", "cloud-api-error", {"resource": resource}


def _service(url: str) -> Optional[str]:
    """The kind of resource an OpenStack request was about, from its URL."""
    path = url.lower()
    for words, kind in (
        (("/servers", "/flavors", "/os-keypairs", "/os-quota", "/compute", ":8774"), "compute"),
        (("/volumes", "/snapshots", "/types", "/volume", ":8776"), "volume"),
        (("/images", "/image", ":9292"), "image"),
        (
            (
                "/ports",
                "/networks",
                "/subnets",
                "/security-group",
                "/routers",
                "/floatingips",
                ":9696",
            ),
            "network",
        ),
    ):
        if any(word in path for word in words):
            return kind
    return None


# The words quota errors use, longest first, as the limit they name.
_LIMIT_WORDS = (
    ("security_group_rule", "security-group-rules"),
    ("security_group", "security-groups"),
    ("floatingip", "floating-ips"),
    ("gigabytes", "gigabytes"),
    ("key_pair", "key-pairs"),
    ("snapshots", "snapshots"),
    ("instances", "instances"),
    ("subnet", "subnets"),
    ("router", "routers"),
    ("network", "networks"),
    ("cores", "cores"),
    ("ram", "ram"),
    ("port", "ports"),
    ("volumes", "volumes"),
)


def _limit(text: str) -> Optional[str]:
    for word, limit in _LIMIT_WORDS:
        if re.search(rf"\b{word}s?\b|'{word}'", text):
            return limit
    return None


def _store(error: Exception, operation: str) -> Optional[tuple[str, str, dict[str, Any]]]:
    try:
        from botocore.exceptions import BotoCoreError, ClientError  # noqa: PLC0415
    except ImportError:  # pragma: no cover
        return None
    if isinstance(error, ClientError):
        code = str(((error.response or {}).get("Error") or {}).get("Code") or "")
        if code in (
            "AccessDenied",
            "InvalidAccessKeyId",
            "SignatureDoesNotMatch",
            "403",
            "Forbidden",
        ):
            return "storage-error", "store-denied", {"resource": "store"}
        if code in ("NoSuchKey", "NoSuchBucket", "404", "NotFound"):
            return "storage-error", "object-missing", {"resource": "store"}
        cause = "upload-failed" if operation == "backup" else "store-unreachable"
        return "storage-error", cause, {"resource": "store"}
    if isinstance(error, BotoCoreError):
        return "storage-error", "store-unreachable", {"resource": "store"}
    return None


def classify(error: BaseException, operation: str = "") -> tuple[str, str, dict[str, Any]]:
    """(reasonCode, cause, references) for an exception."""
    if isinstance(error, Failure):
        return error.reason, error.cause, dict(error.references)
    if isinstance(error, Exception):
        found = _openstack(error) or _store(error, operation)
        if found is not None:
            return found
    return "internal-error", "unexpected", {}


def safe_detail(
    cause: str, references: dict[str, Any], incident_id: Optional[str] = None
) -> dict[str, Any]:
    """The event's ``detail``: only the allowed keys, only safe values."""
    detail: dict[str, Any] = {"cause": cause if cause in CAUSES else "unexpected"}
    for key in DETAIL_KEYS[1:-1]:
        value = references.get(key)
        if value is None:
            continue
        value = str(value)
        if key == "resource" and value not in RESOURCES:
            continue
        if key == "limit" and value not in LIMITS:
            continue
        if not SAFE_VALUE.match(value) or ".." in value or IPV4.search(value):
            continue
        detail[key] = value
    if incident_id:
        detail["incident"] = incident_id
    return detail


def report(
    error: BaseException, task_id: str, operation: str = "", log: Optional[logging.Logger] = None
) -> tuple[str, dict[str, Any]]:
    """Log ``error`` with its traceback under a new incident; returns the
    event's reasonCode and detail."""
    reason, cause, references = classify(error, operation)
    incident_id = incident(task_id)
    (log or logging.getLogger("waldur_drim_agent")).error(
        "Operation %s failed (%s/%s), incident %s: %s",
        task_id,
        reason,
        cause,
        incident_id,
        error,
        exc_info=(type(error), error, error.__traceback__),
    )
    return reason, safe_detail(cause, references, incident_id)
