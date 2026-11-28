"""Operation gates (DRIM §9.6): where a recovery or validation stops for
people, and how it waits there.

The manifest declares the gates in ``spec.gates``, each for one operation
(``recover``, ``validate`` or ``failback``) at one position. An earlier form,
``spec.recovery.gates`` without ``operation``, is read as ``recover`` gates.
An operation reads only its own gates; one at a position this DR service
cannot stop that operation at refuses the operation before anything is made
(``precondition-failed``, ``unsupported-operation``).

Boot levels follow the ``depends-on`` graph: level 1 holds the components
that depend on nothing, level *n* those whose deepest chain is *n - 1* long.
A ``before-level`` gate stops after every component of the lower levels has
booted, before any of its level is created; one whose level the manifest
does not have stops after the last level. A ``before-applications`` gate
stops between the components applications do not need and the web and
application tier; at one boundary the ``before-level`` gates come first.

At a gate the run posts ``state-changed`` to WAITING_INPUT with
``instructionsRef: manifest:gates/<id>`` and re-reads the command until the
gate shows ``cleared`` (then RUNNING), ``timed-out`` (Waldur has failed the
operation: the run stops and tears down), or an abort is requested.
"""

from __future__ import annotations

import bisect
import logging
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from waldur_drim_agent.api import Unavailable
from waldur_drim_agent.backup import Aborted
from waldur_drim_agent.failures import Failure, Precondition

logger = logging.getLogger(__name__)

# The positions each operation has, in run order (§9.6).
POSITIONS: dict[str, tuple[str, ...]] = {
    "recover": (
        "before-transfer",
        "after-restore",
        "before-level",
        "before-applications",
        "before-checks",
        "before-handover",
    ),
    "validate": (
        "before-transfer",
        "after-restore",
        "before-level",
        "before-applications",
        "before-checks",
        "before-teardown",
    ),
    "failback": (
        "before-freeze",
        "before-transfer",
        "after-restore",
        "before-level",
        "before-applications",
        "before-checks",
        "before-switchover",
        "before-handover",
        "before-decommission",
    ),
}
# The operations this DR service can stop at the gates of.
SUPPORTED = ("recover", "validate")
BOOT_POSITIONS = ("before-level", "before-applications")
APPLICATION_ROLES = ("web", "application")
# How long past a gate's own timeout the run waits for Waldur to say it timed
# out, before it gives up by itself (Waldur expires gates periodically).
GATE_GRACE_SECONDS = 600
# What a gate without a timeout counts for when sizing a wait around it.
UNBOUNDED_GATE_SECONDS = 7 * 86400
DEFAULT_POLL_SECONDS = 15
TERMINAL = ("COMPLETED", "FAILED", "ABORTED")


class Ended(Exception):
    """Waldur has ended the operation (a gate timed out): stop, report nothing."""


class OperationFailed(Failure):
    """The operation cannot go on: a §9 reason code and a §9.7 cause."""

    def __init__(self, reason: str, cause: str, message: str, **references: Any) -> None:
        """A reason code and cause, a message for the log, and references."""
        super().__init__(message, cause, **references)
        self.reason = reason


def label(gate: dict[str, Any]) -> str:
    """A gate's position as people read it: ``before-level 2``."""
    if gate.get("position") == "before-level":
        return f"before-level {gate.get('level')}"
    return str(gate.get("position"))


def _declared(manifest: Optional[dict[str, Any]]) -> list[Any]:
    """Every gate of the manifest, of any operation: ``spec.gates``, else the
    earlier ``spec.recovery.gates`` as recover gates."""
    spec = (manifest or {}).get("spec") or {}
    if "gates" in spec:
        rows = spec.get("gates") or []
        legacy = False
    else:
        rows = (spec.get("recovery") or {}).get("gates") or []
        legacy = True
    if not isinstance(rows, list):
        msg = "the manifest's gates are not a list"
        raise Precondition(msg, "schema-invalid")
    if legacy:
        return [{**row, "operation": "recover"} if isinstance(row, dict) else row for row in rows]
    return list(rows)


def operation_gates(manifest: Optional[dict[str, Any]], operation: str) -> list[dict[str, Any]]:
    """The gates of ``operation``, in list order, checked: malformed ones
    are ``schema-invalid``; one at a position this DR service cannot stop
    ``operation`` at is ``unsupported-operation``."""
    gates = []
    seen = set()
    for gate in _declared(manifest):
        if not isinstance(gate, dict):
            msg = "the manifest's gates are malformed"
            raise Precondition(msg, "schema-invalid")
        if (gate.get("operation") or "recover") != operation:
            continue
        gate_id, position = gate.get("id"), gate.get("position")
        if (
            not gate_id
            or not isinstance(gate_id, str)
            or not position
            or not isinstance(position, str)
        ):
            msg = f"the manifest's {operation} gates are malformed"
            raise Precondition(msg, "schema-invalid")
        if gate_id in seen:
            msg = f"the gate {gate_id} is listed twice"
            raise Precondition(msg, "schema-invalid")
        seen.add(gate_id)
        if operation not in SUPPORTED or position not in POSITIONS[operation]:
            msg = f"this DR service cannot stop a {operation} at {position} (gate {gate_id})"
            raise Precondition(msg, "unsupported-operation", gate=gate_id)
        if position == "before-level":
            level = gate.get("level")
            if isinstance(level, bool) or not isinstance(level, int) or level < 2:  # noqa: PLR2004
                msg = f"the before-level gate {gate_id} names no boot level of 2 or more"
                raise Precondition(msg, "schema-invalid", gate=gate_id)
        gates.append(gate)
    return gates


# --- boot levels ------------------------------------------------------------


def _edges(manifest: dict[str, Any], names: set[str]) -> dict[str, set[str]]:
    edges: dict[str, set[str]] = {name: set() for name in names}
    for row in (manifest.get("spec") or {}).get("relationships") or []:
        if row.get("type") == "depends-on" and row.get("from") in names and row.get("to") in names:
            edges[row["from"]].add(row["to"])
    return edges


def boot_levels(manifest: dict[str, Any], vms: list[dict[str, Any]]) -> dict[str, int]:
    """Each component's boot level (1 = depends on nothing, §9.6); a cycle is refused."""
    names = {c["name"] for c in vms}
    edges = _edges(manifest, names)
    level: dict[str, int] = {}
    remaining = set(names)
    while remaining:
        ready = {n for n in remaining if all(t in level for t in edges[n])}
        if not ready:
            msg = "the depends-on relationships form a cycle among " + ", ".join(sorted(remaining))
            raise Precondition(msg, "dependency-cycle")
        for name in ready:
            level[name] = 1 + max((level[t] for t in edges[name]), default=0)
        remaining -= ready
    return level


def _boot_order(component: dict[str, Any]) -> int:
    return int((component.get("restore") or {}).get("bootOrder") or 0)


def boot_batches(manifest: dict[str, Any], vms: list[dict[str, Any]]) -> list[list[str]]:
    """The servers in the order they boot: the level in the ``depends-on``
    graph, then ``bootOrder`` within a level (§6.4)."""
    level = boot_levels(manifest, vms)
    order = {c["name"]: (level[c["name"]], _boot_order(c)) for c in vms}
    return [sorted(n for n in order if order[n] == key) for key in sorted(set(order.values()))]


def early_components(manifest: dict[str, Any], vms: list[dict[str, Any]]) -> Optional[set[str]]:
    """The components that boot before the ``before-applications`` gates:
    not web or application, and none such in their dependency closure.
    None when no component declares a role."""
    roles = {c["name"]: c.get("role") for c in vms}
    if not any(roles.values()):
        return None
    edges = _edges(manifest, set(roles))

    def closure(name: str) -> set[str]:
        seen: set[str] = set()
        todo = [name]
        while todo:
            for target in edges[todo.pop()]:
                if target not in seen:
                    seen.add(target)
                    todo.append(target)
        return seen

    return {
        name
        for name in roles
        if roles[name] not in APPLICATION_ROLES
        and not any(roles[d] in APPLICATION_ROLES for d in closure(name))
    }


def boot_phases(
    manifest: dict[str, Any], vms: list[dict[str, Any]], batches: list[list[str]]
) -> tuple[list[list[str]], Optional[int]]:
    """The batches in the order they boot, and where the application phase
    starts (§9.6). Without any role, the batches as they are and None."""
    early = early_components(manifest, vms)
    if early is None:
        return batches, None
    first = [b for b in ([n for n in batch if n in early] for batch in batches) if b]
    second = [b for b in ([n for n in batch if n not in early] for batch in batches) if b]
    return first + second, len(first)


@dataclass
class BootPlan:
    """The boot order and the gates that stop it.

    ``stops[i]`` are the gates waited at before batch ``i``; ``after`` those
    after the last batch, before ``before-checks``."""

    batches: list[list[str]]
    levels: dict[str, int]
    stops: dict[int, list[dict[str, Any]]] = field(default_factory=dict)
    after: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def gates_within(self) -> list[dict[str, Any]]:
        """The gates waited at between two batches (while servers boot)."""
        return [gate for i in sorted(self.stops) for gate in self.stops[i]]


def plan_boot(
    manifest: dict[str, Any], vms: list[dict[str, Any]], gates: list[dict[str, Any]]
) -> BootPlan:
    """Order the boot so that each ``before-level`` gate and the
    ``before-applications`` gates fall where §9.6 puts them.

    Components sort by the ``before-level`` cuts they lie past, then the
    phase (those applications do not need first), then their level and
    ``bootOrder``. Without ``before-level`` gates this is the order of
    ``boot_phases``. When a ``before-level`` gate puts a component the
    applications do not need after an application component, the
    ``before-applications`` gates cannot fall where §9.6 says, and the
    operation is refused."""
    levels = boot_levels(manifest, vms)
    early = early_components(manifest, vms)
    top = max(levels.values(), default=0)
    level_gates = [g for g in gates if g["position"] == "before-level"]
    application_gates = [g for g in gates if g["position"] == "before-applications"]
    cuts = sorted({g["level"] for g in level_gates if g["level"] <= top})

    def phase(name: str) -> int:
        return 0 if early is None or name in early else 1

    components = {c["name"]: c for c in vms}
    key = {
        name: (
            bisect.bisect_right(cuts, levels[name]),
            phase(name),
            levels[name],
            _boot_order(components[name]),
        )
        for name in components
    }
    batches = [sorted(n for n in key if key[n] == k) for k in sorted(set(key.values()))]
    plan = BootPlan(batches, levels)

    for gate in level_gates:
        if gate["level"] > top:
            message = (
                f"gate {gate['id']} stops before boot level {gate['level']}, which the manifest does not have "
                f"(its last is {top}); it stops after the last level, before before-checks"
            )
            plan.warnings.append(message)
            plan.after.append(gate)
            continue
        first = next(
            i for i, batch in enumerate(batches) if any(levels[n] >= gate["level"] for n in batch)
        )
        plan.stops.setdefault(first, []).append(gate)

    if application_gates:
        if early is None:
            plan.warnings.append(
                "manifest has no component roles; before-applications gates opened after every component booted"
            )
            plan.after.extend(application_gates)
        else:
            start = next((i for i, batch in enumerate(batches) if phase(batch[0]) == 1), None)
            if start is None:
                plan.after.extend(application_gates)
            else:
                late = [n for batch in batches[start:] for n in batch if phase(n) == 0]
                if late:
                    gate_id = application_gates[0]["id"]
                    msg = (
                        f"the before-level gates boot {', '.join(late)} after the first application component, "
                        f"so the before-applications gate {gate_id} cannot stop where it should"
                    )
                    raise Precondition(msg, "unsupported-operation", gate=gate_id)
                plan.stops.setdefault(start, []).extend(application_gates)
    return plan


def gate_budget(gate: dict[str, Any]) -> int:
    """How long a run may wait at ``gate``, at most."""
    limit = gate.get("timeoutSeconds")
    if isinstance(limit, bool) or not isinstance(limit, int):
        limit = UNBOUNDED_GATE_SECONDS
    return limit + GATE_GRACE_SECONDS


# --- waiting ----------------------------------------------------------------


class GateWaiter:
    """Waiting at gates, for a run that has ``gates``, ``read_command``,
    ``clock``, ``sleep``, ``emit``, ``settings``, ``operation`` and
    ``check_abort``."""

    noun = "operation"
    gates: list[dict[str, Any]]
    read_command: Callable[[], dict[str, Any]]
    clock: Callable[[], float]
    sleep: Callable[[float], None]
    emit: Callable[..., Any]
    settings: Any
    operation: str
    check_abort: Callable[[], None]

    def _wait_at(self, position: str) -> None:
        """Wait at every gate of ``position``, in list order."""
        self._wait_gates([g for g in self.gates if g["position"] == position])

    def _wait_gates(self, gates: list[dict[str, Any]]) -> None:
        for gate in gates:
            self._wait_gate(gate)

    def _wait_gate(self, gate: dict[str, Any]) -> None:
        """Pause at WAITING_INPUT until Waldur says the gate is cleared."""
        self.check_abort()
        noun = self.noun.capitalize()
        logger.info("%s %s waits at gate %s (%s)", noun, self.operation, gate["id"], label(gate))
        self.emit(
            "state-changed", state="WAITING_INPUT", instructionsRef=f"manifest:gates/{gate['id']}"
        )
        started = self.clock()
        limit = gate.get("timeoutSeconds")
        poll = getattr(self.settings, "gate_poll_interval", None) or DEFAULT_POLL_SECONDS

        def overdue() -> bool:
            return isinstance(limit, int) and self.clock() - started > limit + GATE_GRACE_SECONDS

        def timed_out() -> OperationFailed:
            return OperationFailed(
                "input-timeout",
                "gate-timed-out",
                f"gate {gate['id']} was not cleared in time",
                gate=gate["id"],
            )

        while True:
            try:
                command = self.read_command()
            except Unavailable:
                # Waldur briefly down: keep waiting at the gate.
                logger.warning(
                    "%s %s: cannot read the command at gate %s; waiting",
                    noun,
                    self.operation,
                    gate["id"],
                )
                if overdue():
                    raise timed_out() from None
                self.sleep(poll)
                continue
            if (command.get("parameters") or {}).get("abortRequested"):
                raise Aborted
            entry: dict[str, Any] = next(
                (g for g in command.get("gates") or [] if g.get("id") == gate["id"]), {}
            )
            state = entry.get("state") or "pending"
            if state == "cleared":
                break
            if state == "timed-out" or str(command.get("state") or "").upper() in TERMINAL:
                msg = f"gate {gate['id']} timed out; Waldur has failed the {self.noun}"
                raise Ended(msg)
            if overdue():
                raise timed_out()
            self.sleep(poll)
        logger.info("Gate %s cleared; %s %s resumes", gate["id"], self.noun, self.operation)
        self.emit("state-changed", state="RUNNING")
