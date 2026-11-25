"""A recovery: a package revision restored into a DR profile's target and
handed over (DRIM §8.3 ``recovery`` launch mode, §9.6 gates).

The command names the revision (``parameters.revision``, with its
``indexChecksum``) and the DR profile (``parameters.profile``); the agent's
configuration maps the profile to an existing OpenStack project
(``recovery.targets``). The package's own manifest says what to restore; the
command's manifest adds the profile and the gates, as Waldur has them now.

The run, in order:

1. the package: ``index.json`` against the checksum Waldur expects, every
   small artifact's size and SHA-256, each disk present (nothing is made
   in the target yet);
2. gates ``before-transfer``;
3. transfer: each disk streamed from the store into Glance, checked on the
   way (§8.1), and a volume made from it once every disk checked out;
4. gates ``after-restore``;
5. the networks (captured CIDR, or the profile's subnet; or an existing
   network the target maps), routed to ``external_network`` when the target
   names one; the security groups with their captured rules, peer groups
   mapped; a port per interface, at its captured address where it is free;
6. the servers, level by level of the ``depends-on`` graph (``bootOrder``
   breaks ties, §6.4), each level only once the startup gates on its edges
   pass, checked from inside the target by a probe VM;
7. gates ``before-applications``, then ``before-handover``;
8. hand-over: the probe, its ports and groups, the run's key and the
   images are deleted; the recovered servers, volumes, networks, router and
   groups stay, running. DNS cut-over is manual (§8.3).

At a gate the run posts ``state-changed`` to WAITING_INPUT with
``instructionsRef: manifest:gates/<id>`` and re-reads the command until the
gate shows ``cleared`` (then ``state-changed`` to RUNNING), ``timed-out`` (Waldur
has failed the operation: the run stops), or an abort is requested.

A failed or aborted run deletes what it made, unless the target says
``keep_on_failure``. Events carry stages, counters, components and package
paths only (§9.5).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import math
import shlex
import time
from typing import Any, Callable, Optional

import yaml

from waldur_site_agent_drim import package, sandbox
from waldur_site_agent_drim.api import Unavailable
from waldur_site_agent_drim.failures import Failure
from waldur_site_agent_drim.backup import Aborted, Precondition
from waldur_site_agent_drim.validate import (
    FAILED,
    POLL_SECONDS,
    SAFE_PATH,
    ChecksumMismatch,
    Restore,
    _literal,
    _missing,
    allocation_pools,
    http_url,
    parse_target,
    probe_user_data,
    read_probe,
    ssh_keypair,
    tcp_script,
    teardown,
    verified,
)

logger = logging.getLogger(__name__)

POSITIONS = ("before-transfer", "after-restore", "before-applications", "before-handover")
CONTROL = "dr-service"
DEFAULT_STARTUP_TIMEOUT = 600
# How long past a gate's own timeout the run waits for Waldur to say it timed
# out, before it gives up by itself (Waldur expires gates periodically).
GATE_GRACE_SECONDS = 600
TERMINAL = ("COMPLETED", "FAILED", "ABORTED")

# Runs on the probe VM: each startup gate watched until its target answers,
# from the probe itself or over SSH from the component the gate names.
GATE_PROBE_SCRIPT = r"""
import json, subprocess, threading, time

KEY = "/run/drim/key"
SSH = ["ssh", "-i", KEY, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
       "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR"]

def say(kind, **fields):
    line = "DRIM-" + kind + (" " + json.dumps(fields, separators=(",", ":")) if fields else "")
    for target in ("/dev/ttyS0", "/dev/console"):
        try:
            with open(target, "w") as console:
                console.write(line + "\n")
            break
        except OSError:
            continue

def run(argv, timeout, stdin=b""):
    try:
        done = subprocess.run(argv, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=timeout)
        return done.returncode, done.stdout.decode(errors="replace")
    except subprocess.TimeoutExpired:
        return 124, "timeout"

def main():
    with open("/run/drim/plan.json") as source:
        plan = json.load(source)
    say("PROBE")
    deadline = time.time() + plan["seconds"]

    def watch(row):
        script = row["script"].encode()
        user, last = None, "none"
        while time.time() < deadline:
            if row.get("host"):
                last = "no-ssh"
                for candidate in ([user] if user else plan["users"]):
                    rc, out = run(SSH + [candidate + "@" + row["host"], "bash -s"], 40, script)
                    if rc != 255:
                        user = candidate
                        words = out.split()
                        last = words[-1] if words else "none"
                        break
            else:
                rc, out = run(["bash", "-s"], 40, script)
                words = out.split()
                last = words[-1] if words else "none"
            if last == "open":
                say("CHECK", i=row["i"], rc=0, out="open")
                return
            time.sleep(5)
        say("CHECK", i=row["i"], rc=1, out=last)

    threads = [threading.Thread(target=watch, args=(row,)) for row in plan["rows"]]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    say("DONE")

main()
"""


class Ended(Exception):
    """Waldur has ended the operation (a gate timed out): stop, report nothing."""


class RecoveryFailed(Failure):
    """The recovery cannot go on: a §9 reason code and a §9.7 cause."""

    def __init__(self, reason: str, cause: str, message: str, **references: Any) -> None:
        """A reason code and cause, a message for the log, and references."""
        super().__init__(message, cause, **references)
        self.reason = reason


def recovery_gates(manifest: Optional[dict[str, Any]]) -> list[dict[str, Any]]:
    """``spec.recovery.gates`` of the command's manifest, checked."""
    gates = (((manifest or {}).get("spec") or {}).get("recovery") or {}).get("gates") or []
    seen = set()
    for gate in gates:
        if not isinstance(gate, dict) or not gate.get("id") or gate.get("position") not in POSITIONS:
            msg = "the manifest's recovery gates are malformed"
            raise Precondition(msg, "schema-invalid")
        if gate["id"] in seen:
            msg = f"the gate {gate['id']} is listed twice"
            raise Precondition(msg, "schema-invalid")
        seen.add(gate["id"])
    return list(gates)


def _boot_order(component: dict[str, Any]) -> int:
    return int((component.get("restore") or {}).get("bootOrder") or 0)


def boot_batches(manifest: dict[str, Any], vms: list[dict[str, Any]]) -> list[list[str]]:
    """The servers in the order they boot: the depth in the ``depends-on``
    graph, then ``bootOrder`` within a depth (§6.4). A cycle is refused."""
    names = {c["name"] for c in vms}
    edges: dict[str, set[str]] = {name: set() for name in names}
    for row in (manifest.get("spec") or {}).get("relationships") or []:
        if row.get("type") == "depends-on" and row.get("from") in names and row.get("to") in names:
            edges[row["from"]].add(row["to"])
    depth: dict[str, int] = {}
    remaining = set(names)
    while remaining:
        ready = {n for n in remaining if all(t in depth for t in edges[n])}
        if not ready:
            msg = "the depends-on relationships form a cycle among " + ", ".join(sorted(remaining))
            raise Precondition(msg, "dependency-cycle")
        for name in ready:
            depth[name] = 1 + max((depth[t] for t in edges[name]), default=-1)
        remaining -= ready
    order = {c["name"]: (depth[c["name"]], _boot_order(c)) for c in vms}
    return [
        sorted(n for n in names if order[n] == key) for key in sorted(set(order.values()))
    ]


APPLICATION_ROLES = ("web", "application")


def boot_phases(
    manifest: dict[str, Any], vms: list[dict[str, Any]], batches: list[list[str]]
) -> tuple[list[list[str]], Optional[int]]:
    """The batches in the order they boot, and where the application phase
    starts (§9.6): first every component that is not web or application and
    whose dependency closure holds none, then the web and application
    components and everything depending on them. Without any role, the
    batches as they are and None: the gates open after everything booted."""
    roles = {c["name"]: c.get("role") for c in vms}
    if not any(roles.values()):
        return batches, None
    names = set(roles)
    edges: dict[str, set[str]] = {name: set() for name in names}
    for row in (manifest.get("spec") or {}).get("relationships") or []:
        if row.get("type") == "depends-on" and row.get("from") in names and row.get("to") in names:
            edges[row["from"]].add(row["to"])

    def closure(name: str) -> set[str]:
        seen: set[str] = set()
        todo = [name]
        while todo:
            for target in edges[todo.pop()]:
                if target not in seen:
                    seen.add(target)
                    todo.append(target)
        return seen

    early = {
        name
        for name in names
        if roles[name] not in APPLICATION_ROLES
        and not any(roles[d] in APPLICATION_ROLES for d in closure(name))
    }
    first = [[n for n in batch if n in early] for batch in batches]
    second = [[n for n in batch if n not in early] for batch in batches]
    first = [b for b in first if b]
    second = [b for b in second if b]
    return first + second, len(first)


def startup_gates(manifest: dict[str, Any], vms: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The startup gates on the ``depends-on`` edges between restored VMs."""
    names = {c["name"] for c in vms}
    rows = []
    for row in (manifest.get("spec") or {}).get("relationships") or []:
        gate = row.get("startupGate")
        if row.get("type") != "depends-on" or not isinstance(gate, dict):
            continue
        dependent, depended = row.get("from"), row.get("to")
        if dependent not in names or depended not in names:
            continue
        check = gate.get("check") or "tcp"
        edge = f"{dependent} -> {depended}"
        if check == "none":
            logger.info("Startup gate %s declares no check; its ordering is not verified", edge)
            continue
        if check not in ("tcp", "http"):
            msg = f"the startup gate {edge} uses a {check} check, which this DR service cannot run"
            raise Precondition(msg, "startup-gate-refused", component=dependent, gate=depended)
        target, port, path = parse_target(str(gate.get("target") or depended), check)
        if target not in names or port is None:
            msg = f"the startup gate {edge} names no restored target and port"
            raise Precondition(msg, "startup-gate-refused", component=dependent)
        if check == "http" and not SAFE_PATH.match(path):
            msg = f"the startup gate {edge} names an unsupported path"
            raise Precondition(msg, "startup-gate-refused", component=dependent, gate=depended)
        rows.append(
            {
                "dependent": dependent,
                "target": target,
                "port": port,
                "path": path,
                "check": check,
                "from": gate.get("from") or CONTROL,
                "timeout": int(gate.get("timeoutSeconds") or DEFAULT_STARTUP_TIMEOUT),
                "edge": edge,
            }
        )
    return rows


def gate_script(check: str, host: str, port: int, path: str) -> str:
    """One attempt; prints ``open`` when the target is ready."""
    if check == "http":
        return (
            f"u={shlex.quote(http_url(host, port, path))}\n"
            """s=$(curl -s -o /dev/null -m 10 -w '%{http_code}' "$u")\n"""
            'case "$s" in 2??|3??) echo open;; *) echo "http-$s";; esac\n'
        )
    return tcp_script(host, port, 1)


def _in(address: Optional[str], cidr: str) -> bool:
    try:
        return address is not None and ipaddress.ip_address(address) in ipaddress.ip_network(
            cidr, strict=False
        )
    except ValueError:
        return False


class Recovery(Restore):
    """One recovery run."""

    def __init__(  # noqa: PLR0913
        self,
        command: dict[str, Any],
        box: Any,
        s3: Any,
        emit: Callable[..., Any],
        read_command: Callable[[], dict[str, Any]],
        settings: Any,
        target: Any,
        parallel_restores: int = 4,
        sleep: Callable[[float], None] = time.sleep,
        clock: Optional[Callable[[], float]] = None,
        verify_first: bool = False,
    ) -> None:
        """Prepare a recovery of ``command`` into ``box`` (a ``RecoveryTarget``)."""
        self.read_command = read_command
        self.verify_first = verify_first
        super().__init__(
            command,
            box,
            s3,
            emit,
            self._abort_requested,
            settings,
            parallel_restores,
            sleep,
        )
        self.prefix = sandbox.recovery_prefix(self.operation)
        self.target = target
        self.clock = clock or time.monotonic
        self.gates = recovery_gates(command.get("manifest"))
        # Made for the run only; deleted at hand-over.
        self.temporary: dict[str, list[str]] = {kind: [] for kind in sandbox.KINDS}
        self.handed_over = False
        self.warnings: list[str] = []
        # Images kept as the bases of cloned volumes, by name.
        self.bases: list[dict[str, Any]] = []
        self.group_fidelity: list[dict[str, Any]] = []
        self.probe = ""

    # --- plumbing ------------------------------------------------------

    def _abort_requested(self) -> bool:
        try:
            return bool((self.read_command().get("parameters") or {}).get("abortRequested"))
        except Unavailable:
            # Waldur briefly down: keep working; an abort is seen later.
            logger.warning("Recovery %s: cannot read the command; carrying on", self.operation)
            return False

    def _temp(self, kind: str, resource_id: str) -> str:
        self._made(kind, resource_id)
        self.temporary[kind].append(resource_id)
        return resource_id

    def _volume_name(self, component: str, number: int) -> str:
        return f"{component}-disk-{number}"

    def _profile(self) -> dict[str, Any]:
        wanted = (self.command.get("parameters") or {}).get("profile")
        for profile in ((self.command.get("manifest") or {}).get("spec") or {}).get("profiles") or []:
            if isinstance(profile, dict) and profile.get("name") == wanted:
                return profile
        return {}

    def _flavor(self, component: dict[str, Any]) -> tuple[str, int, int]:
        """The target's override, the profile's exact flavorMapping, else the
        smallest flavor that meets the requirements (nearest fit, §10)."""
        name = component["name"]
        override = (self.target.flavor_overrides or {}).get(name)
        if override:
            return self.box.flavor(override)
        requirements = component.get("requirements") or {}
        cpu = int(requirements.get("cpu") or 1)
        memory = float(requirements.get("memoryGiB") or 0.5)
        zone = ((self._profile().get("platform") or {}).get(component.get("targetRef") or "vm")) or {}
        for row in zone.get("flavorMapping") or []:
            match = row.get("match") if isinstance(row, dict) else None
            if (
                match
                and row.get("flavor")
                and int(match.get("cpu", cpu)) == cpu
                and float(match.get("memoryGiB", memory)) == memory
            ):
                return self.box.flavor(row["flavor"])
        return self.box.smallest_flavor(cpu, int(math.ceil(memory * 1024)))

    # --- the run -------------------------------------------------------

    def run(self) -> dict[str, Any]:
        """Recover; returns what was recovered, for the log."""
        store = self.command["store"]
        reader = package.PackageReader(self.s3, store["bucket"], self.command["infosystemId"])
        revision = self._revision(reader)
        index, manifest = self._verify_package(reader, revision)
        if self.verify_first:
            # Every disk checked in full before anything is made (and before
            # anyone is asked to clear a gate), at the cost of reading the
            # package twice; without it disks are checked while they stream
            # and a mismatch tears down what was made.
            self._verify_disks(reader, revision, index)
        vms = self._vms(manifest)
        if not vms:
            msg = "the package holds no VM to recover"
            raise Precondition(msg, "schema-invalid")
        batches, split = boot_phases(manifest, vms, boot_batches(manifest, vms))
        if split is None:
            warning = (
                "manifest has no component roles; before-applications gates opened after every component booted"
            )
            logger.warning("Recovery %s: %s", self.operation, warning)
            self.warnings.append(warning)
        gates = startup_gates(manifest, vms)
        level = {name: number for number, batch in enumerate(batches) for name in batch}
        for row in gates:
            if level[row["target"]] >= level[row["dependent"]]:
                msg = f"the startup gate {row['edge']} waits for {row['target']}, which does not boot first"
                raise Precondition(msg, "startup-gate-refused", component=row["dependent"], gate=row["target"])
        if gates and not (self.settings.probe_image and self.settings.probe_flavor):
            msg = "the manifest has startup gates and no recovery probe_image/probe_flavor is configured"
            raise Precondition(msg, "probe-image-unusable")
        try:
            self._gates("before-transfer")
            self.check_abort()
            self.box.open()
            if self.target.project_id and self.box.project_id != self.target.project_id:
                msg = "the recovery target's connection is not scoped to its configured project"
                raise Precondition(msg, "project-not-allowed")
            self.flavors = {c["name"]: self._flavor(c) for c in vms}
            volumes: dict[tuple[str, int], str] = {}
            jobs = [(c, n) for c in vms for n in range(len(c.get("disks") or []))]
            try:
                self._restore_disks(reader, revision, index, jobs, volumes)
            except ChecksumMismatch as e:
                raise RecoveryFailed(
                    "validation-failed", "artifact-mismatch", f"{e.path} does not match the index", artifact=e.path
                ) from e
            self._gates("after-restore")
            network = self._network(manifest, vms, bool(gates))
            servers = self._boot(vms, batches, volumes, network, gates, split)
            if split is None:
                self._gates("before-applications")
            self._gates("before-handover")
            self._handover(network)
        except BaseException as e:
            self._failed(e)
            raise
        summary = {
            "revision": revision,
            "components": sorted(servers),
            "volumes": len(volumes),
            "networks": sorted(network["networks"]),
            "routed": bool(network["router"]),
            "addressesPreserved": sum(1 for v in network["preserved"].values() if v),
            "securityGroups": self.group_fidelity,
            "baseImages": self.bases,
            "warnings": self.warnings,
        }
        self._progress("restore", 99, step="finalizing", itemsDone=len(servers), itemsTotal=len(vms))
        return summary

    def _failed(self, error: BaseException) -> None:
        """Tear down what the run made, unless it was handed over or is kept."""
        if self.handed_over or not any(self.created.values()):
            return
        if self.target.keep_on_failure:
            logger.warning(
                "Recovery %s stopped; keeping what it made (keep_on_failure): %s",
                self.operation,
                ", ".join(f"{len(v)} {k}" for k, v in self.created.items() if v),
            )
            return
        if not isinstance(error, Ended):
            try:
                self._progress("cleanup", 97)
            except Exception:
                logger.exception("Could not report the cleanup of recovery %s", self.operation)
        if not teardown(self.box, self.created):
            logger.error(
                "Recovery %s left %s",
                self.operation,
                ", ".join(f"{len(v)} {k}" for k, v in self.created.items() if v),
            )

    # --- gates (§9.6) --------------------------------------------------

    def _gates(self, position: str) -> None:
        for gate in self.gates:
            if gate["position"] == position:
                self._wait_gate(gate)

    def _wait_gate(self, gate: dict[str, Any]) -> None:
        """Pause at WAITING_INPUT until Waldur says the gate is cleared."""
        self.check_abort()
        logger.info("Recovery %s waits at gate %s (%s)", self.operation, gate["id"], gate["position"])
        self.emit("state-changed", state="WAITING_INPUT", instructionsRef=f"manifest:gates/{gate['id']}")
        started = self.clock()
        limit = gate.get("timeoutSeconds")
        while True:
            try:
                command = self.read_command()
            except Unavailable:
                # Waldur briefly down: keep waiting at the gate.
                logger.warning("Recovery %s: cannot read the command at gate %s; waiting", self.operation, gate["id"])
                if isinstance(limit, int) and self.clock() - started > limit + GATE_GRACE_SECONDS:
                    raise RecoveryFailed(
                        "input-timeout", "gate-timed-out", f"gate {gate['id']} was not cleared in time", gate=gate["id"]
                    ) from None
                self.sleep(self.settings.gate_poll_interval)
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
                msg = f"gate {gate['id']} timed out; Waldur has failed the recovery"
                raise Ended(msg)
            if isinstance(limit, int) and self.clock() - started > limit + GATE_GRACE_SECONDS:
                raise RecoveryFailed(
                    "input-timeout", "gate-timed-out", f"gate {gate['id']} was not cleared in time", gate=gate["id"]
                )
            self.sleep(self.settings.gate_poll_interval)
        logger.info("Gate %s cleared; recovery %s resumes", gate["id"], self.operation)
        self.emit("state-changed", state="RUNNING")

    # --- the package ---------------------------------------------------

    def _verify_package(
        self, reader: package.PackageReader, revision: str
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """The index, its small artifacts and the disks' presence; nothing
        is made in the target before this passes."""
        try:
            index_bytes = reader.read(revision, "index.json")
        except Exception as e:
            if _missing(e):
                msg = f"the store has no package revision {revision}"
                raise Precondition(msg, "package-missing") from e
            raise
        expected = (self.command.get("parameters") or {}).get("indexChecksum")
        if expected and expected.lower() != hashlib.sha256(index_bytes).hexdigest():
            raise RecoveryFailed(
                "validation-failed", "index-mismatch", "index.json does not match its checksum", artifact="index.json"
            )
        index = json.loads(index_bytes)
        problem = package.identity_problem(index, self.command["infosystemId"], revision)
        if problem:
            raise RecoveryFailed("validation-failed", "index-identity-mismatch", problem, artifact="index.json")
        artifacts = index.get("artifacts") or {}
        if not all(package.is_artifact_path(p) for p in artifacts):
            raise RecoveryFailed(
                "validation-failed", "index-mismatch", "the index names a path outside the package", artifact="index.json"
            )
        small = sorted((p, e) for p, e in artifacts.items() if e.get("compression", "none") == "none")
        manifest: Optional[dict[str, Any]] = None
        for number, (path, entry) in enumerate(small):
            self.check_abort()
            self._progress("verify", 2, artifact=path, step="reading", itemsDone=number, itemsTotal=len(artifacts))
            try:
                data = reader.read(revision, path)
            except Exception as e:
                if not _missing(e):
                    raise
                data = None
            if (
                data is None
                or len(data) != entry.get("sizeBytes")
                or hashlib.sha256(data).hexdigest() != entry.get("sha256")
            ):
                cause = "artifact-missing" if data is None else "artifact-mismatch"
                raise RecoveryFailed("validation-failed", cause, f"{path} does not match the index", artifact=path)
            if path == "manifest.yaml":
                manifest = yaml.safe_load(data)
        if not isinstance(manifest, dict):
            raise RecoveryFailed(
                "validation-failed", "manifest-invalid", "the package has no manifest", artifact="manifest.yaml"
            )
        for component in self._vms(manifest):
            for number in range(len(component.get("disks") or [])):
                path = f"snapshots/vm/{component['name']}/disk-{number}"
                if not package.is_artifact_path(path):
                    raise RecoveryFailed(
                        "validation-failed",
                        "manifest-invalid",
                        "a component name is not usable in a path",
                        artifact="manifest.yaml",
                    )
                if path not in artifacts:
                    raise RecoveryFailed("validation-failed", "artifact-missing", f"{path} is missing", artifact=path)
        return index, manifest

    def _verify_disks(self, reader: package.PackageReader, revision: str, index: dict[str, Any]) -> None:
        """Stream every disk artifact through its compressed and raw SHA-256."""
        disks = sorted(
            (p, e) for p, e in (index.get("artifacts") or {}).items() if e.get("compression", "none") != "none"
        )
        for number, (path, entry) in enumerate(disks):
            self.check_abort()
            total = int(entry.get("uncompressedSizeBytes") or entry.get("sizeBytes") or 0)
            state = {"at": time.monotonic()}

            def on_chunk(done: int, path: str = path, total: int = total, state: dict = state) -> None:
                if time.monotonic() - state["at"] >= 10:  # noqa: PLR2004
                    state["at"] = time.monotonic()
                    self.check_abort()
                    self._progress("verify", 3, artifact=path, step="reading", bytesDone=done,
                                   bytesTotal=total, itemsDone=number, itemsTotal=len(disks))

            self._progress("verify", 3, artifact=path, step="reading", bytesDone=0, bytesTotal=total,
                           itemsDone=number, itemsTotal=len(disks))
            try:
                for _ in verified(reader.chunks(revision, path), path, entry, on_chunk):
                    pass
            except ChecksumMismatch as e:
                raise RecoveryFailed(
                    "validation-failed", "artifact-mismatch", f"{path} does not match the index", artifact=path
                ) from e

    # --- networks and security groups ----------------------------------

    def _network(  # noqa: C901, PLR0912, PLR0915
        self, manifest: dict[str, Any], vms: list[dict[str, Any]], probe: bool
    ) -> dict[str, Any]:
        """The networks, routed when the target says so; the groups with
        their captured rules; a port per interface."""
        self.check_abort()
        self._progress("restore", 56)
        declared: dict[str, dict[str, Any]] = {}
        groups: dict[str, list[dict[str, Any]]] = {}
        interfaces: dict[str, list[dict[str, Any]]] = {}
        for component in vms:
            topology = component.get("topology") or {}
            for net in topology.get("networks") or []:
                declared.setdefault(net["name"], net)
            for group in topology.get("securityGroups") or []:
                groups.setdefault(group["name"], group.get("rules") or [])
            rows = topology.get("interfaces") or []
            if not rows:
                rows = [{"network": "default", "addresses": [], "securityGroups": []}]
            interfaces[component["name"]] = rows
        for rules in list(groups.values()):
            for rule in rules:
                if rule.get("remoteRef"):
                    groups.setdefault(rule["remoteRef"], [])
        names = sorted({row["network"] for rows in interfaces.values() for row in rows})
        captured: dict[str, set[str]] = {name: set() for name in names}
        for rows in interfaces.values():
            for row in rows:
                captured[row["network"]].update(
                    a["ip"] for a in row.get("addresses") or [] if a.get("ip")
                )

        profile_networks = self._profile().get("networks") or {}
        networks: dict[str, tuple[str, str]] = {}
        cidrs: dict[str, str] = {}
        cidr_map: dict[str, str] = {}
        made_subnets: list[str] = []
        for name in names:
            source = (declared.get(name) or {}).get("cidr")
            mapped = (self.target.networks or {}).get(name)
            if mapped:
                network_id, subnet_id, cidr = self.box.find_network(mapped)
            else:
                wanted = profile_networks.get(name)
                cidr = (wanted.get("subnet") if isinstance(wanted, dict) else None) or source
                if not cidr:
                    msg = f"the network {name} has no captured CIDR and the profile maps none"
                    raise Precondition(msg, "schema-invalid")
                gateway = (declared.get(name) or {}).get("gateway")
                if not _in(gateway, cidr):
                    gateway = str(next(iter(ipaddress.ip_network(cidr, strict=False).hosts())))
                reserved = {ip for ip in captured[name] if _in(ip, cidr)} | {gateway}
                network_id, subnet_id = self.box.create_network(
                    name, cidr, allocation_pools(cidr, reserved), gateway_ip=gateway
                )
                self._made("networks", network_id)
                made_subnets.append(subnet_id)
            networks[name] = (network_id, subnet_id)
            cidrs[name] = cidr
            if source and source != cidr:
                cidr_map[source] = cidr

        router = ""
        if self.target.external_network and made_subnets:
            router = self._made(
                "routers", self.box.create_router(self._name("router"), self.target.external_network)
            )
            for subnet_id in made_subnets:
                self.box.add_router_interface(router, subnet_id)

        group_ids = {name: self._made("groups", self.box.create_security_group(name)) for name in sorted(groups)}
        for name in sorted(groups):
            self.group_fidelity.append(self._rules(group_ids[name], name, groups[name], group_ids, cidr_map))
        control = admit = ""
        if probe:
            # The probe may reach every recovered port while the run lasts;
            # hand-over takes that away again.
            control = self._temp("groups", self.box.create_security_group(self._name("sg", "control")))
            for ethertype in ("IPv4", "IPv6"):
                self.box.add_rule(control, direction="egress", ethertype=ethertype)
            admit = self._temp("groups", self.box.create_security_group(self._name("sg", "admit-control")))
            self.box.add_rule(admit, direction="ingress", ethertype="IPv4", remote_group_id=control)

        ports: dict[str, list[str]] = {}
        port_groups: dict[str, list[str]] = {}
        addresses: dict[str, dict[str, str]] = {}
        preserved: dict[str, bool] = {}
        for component in vms:
            name = component["name"]
            ports[name], addresses[name], preserved[name] = [], {}, True
            for number, row in enumerate(interfaces[name]):
                network_id, subnet_id = networks[row["network"]]
                wanted_ip = next((a["ip"] for a in row.get("addresses") or [] if a.get("ip")), None)
                address = wanted_ip if _in(wanted_ip, cidrs[row["network"]]) else None
                security = row.get("portSecurity", True)
                own = [group_ids[g] for g in row.get("securityGroups") or [] if g in group_ids]
                port_id, ip = self.box.create_port(
                    f"{name}-{row.get('name') or number}",
                    network_id,
                    subnet_id,
                    address,
                    own + ([admit] if admit and security else []),
                    port_security=security,
                )
                self._made("ports", port_id)
                if admit and security:
                    port_groups[port_id] = own
                ports[name].append(port_id)
                addresses[name].setdefault(row["network"], ip)
                preserved[name] = preserved[name] and bool(wanted_ip) and ip == wanted_ip
        return {
            "networks": networks,
            "interfaces": interfaces,
            "ports": ports,
            "port_groups": port_groups,
            "addresses": addresses,
            "preserved": preserved,
            "control": control,
            "router": router,
        }

    # --- booting, behind the startup gates (§6.4) ----------------------

    def _boot(  # noqa: C901
        self,
        vms: list[dict[str, Any]],
        batches: list[list[str]],
        volumes: dict[tuple[str, int], str],
        network: dict[str, Any],
        gates: list[dict[str, Any]],
        split: Optional[int] = None,
    ) -> dict[str, str]:
        """Boot batch by batch; before each, wait for the startup gates on its
        edges. Before batch ``split`` (the first of the application phase),
        stop at the ``before-applications`` gates (§9.6)."""
        level_of = {name: number for number, batch in enumerate(batches) for name in batch}
        components = {c["name"]: c for c in vms}
        addresses = network["addresses"]
        rows: list[dict[str, Any]] = []
        key_holders: set[str] = set()
        for gate in gates:
            target = addresses[gate["target"]]
            host: Optional[str] = None
            target_ip = next(iter(target.values()))
            source = gate["from"]
            # From a component only when it is up before the dependent is,
            # and shares a network with the target; else from the probe.
            if source in level_of and level_of[source] < level_of[gate["dependent"]]:
                shared = [n for n in addresses[source] if n in target]
                if shared:
                    host = _literal(addresses[source][shared[0]])
                    target_ip = target[shared[0]]
                    key_holders.add(source)
            if host is None and source != CONTROL:
                logger.info("Startup gate %s is checked from the probe, not %s", gate["edge"], source)
            rows.append(
                {
                    **gate,
                    "i": len(rows),
                    "host": host,
                    "script": gate_script(gate["check"], target_ip, gate["port"], gate["path"]),
                }
            )
        unfiltered = any(
            not row.get("portSecurity", True) for rows_ in network["interfaces"].values() for row in rows_
        )
        if key_holders and unfiltered:
            # A port without port security could take the probe's address and
            # read its user-data, which would hold the run's key: check
            # every gate from the probe instead.
            logger.info("A recovered port has port security off; startup gates are checked from the probe")
            key_holders.clear()
            for row in rows:
                if row["host"]:
                    gate = next(g for g in gates if g["edge"] == row["edge"])
                    target_ip = next(iter(addresses[gate["target"]].values()))
                    row["host"] = None
                    row["script"] = gate_script(gate["check"], target_ip, gate["port"], gate["path"])
        keypair = None
        if rows:
            keypair = self._start_probe(rows, network, len(batches), bool(key_holders))

        servers: dict[str, str] = {}
        total = len(vms) or 1
        for number, batch in enumerate(batches):
            if number == split:
                self._gates("before-applications")
            self.check_abort()
            waiting = [row for row in rows if row["dependent"] in batch]
            if waiting:
                self._wait_startup(waiting)
            self._progress(
                "restore",
                60 + int(25 * len(servers) / total),
                step="booting",
                component=batch[0],
                itemsDone=len(servers),
                itemsTotal=total,
            )
            made = {}
            for name in batch:
                component = components[name]
                disks = [volumes[(name, n)] for n in range(len(component.get("disks") or []))]
                made[name] = self._made(
                    "servers",
                    self.box.create_server(
                        name,
                        self.flavors[name][0],
                        network["ports"][name],
                        volumes=disks,
                        key_name=keypair if name in key_holders else None,
                    ),
                )
            for name, (verdict, why) in self._wait_booted(made).items():
                if verdict == FAILED:
                    cause = {"not-active": "boot-timeout", "boot-failed": "boot-failed"}.get(str(why), "cloud-api-error")
                    raise RecoveryFailed(
                        "internal-error", cause, f"{name} did not boot ({why})", component=name, resource="compute"
                    )
                if verdict is None:
                    logger.info("%s gave no boot marker (%s); its startup gates decide", name, why)
            servers.update(made)
            self._progress(
                "restore", 60 + int(25 * len(servers) / total), itemsDone=len(servers), itemsTotal=total
            )
            logger.info("Recovery %s: level %d of %d up", self.operation, number + 1, len(batches))
        if split is not None and split >= len(batches):
            self._gates("before-applications")
        return servers

    def _start_probe(
        self, rows: list[dict[str, Any]], network: dict[str, Any], levels: int, needs_key: bool
    ) -> Optional[str]:
        """Boot the probe that watches the startup gates; returns the run's
        keypair when a gate is checked from a component."""
        settings = self.settings
        private, keypair = "", None
        if needs_key:
            private, public = ssh_keypair()
            keypair = self._temp("keypairs", self.box.create_keypair(self._name("key"), public))
        ports = []
        for number, name in enumerate(sorted(network["networks"])):
            network_id, subnet_id = network["networks"][name]
            port_id, _ = self.box.create_port(
                self._name("probe", str(number)), network_id, subnet_id, None, [network["control"]]
            )
            ports.append(self._temp("ports", port_id))
        plan = {
            "users": list(settings.ssh_users),
            # Every gate may wait for every level to boot.
            "seconds": levels * settings.boot_timeout + sum(r["timeout"] for r in rows) + 600,
            "rows": [
                {k: r[k] for k in ("i", "host", "script", "target", "port")}
                for r in rows
            ],
        }
        flavor = self.box.flavor(settings.probe_flavor)[0]
        self.probe = self._temp(
            "servers",
            self.box.create_server(
                self._name("probe"),
                flavor,
                ports,
                image_id=self.box.image_id(settings.probe_image),
                user_data=probe_user_data(private, plan, GATE_PROBE_SCRIPT),
            ),
        )
        return keypair

    def _wait_startup(self, rows: list[dict[str, Any]]) -> None:
        """Wait until the probe says each gate's target answers; a gate that
        does not within its timeout stops the recovery (§6.4)."""
        started = self.clock()
        pending = {row["i"]: row for row in rows}
        while pending:
            self.check_abort()
            if self.box.server_status(self.probe) == "ERROR":
                row = next(iter(pending.values()))
                raise RecoveryFailed(
                    "internal-error",
                    "guest-unreachable",
                    f"the probe failed; the startup gate {row['edge']} cannot be checked",
                    component=row["dependent"],
                    gate=row["target"],
                )
            results, _, _ = read_probe(self.box.console(self.probe))
            for i in list(pending):
                if (results.get(i) or {}).get("rc") == 0:
                    logger.info("Startup gate %s passed", pending.pop(i)["edge"])
            if pending:
                self._progress(
                    "verify",
                    self._percent,
                    step="waiting",
                    component=next(iter(pending.values()))["dependent"],
                    itemsDone=len(rows) - len(pending),
                    itemsTotal=len(rows),
                )
            for row in pending.values():
                if self.clock() - started > row["timeout"]:
                    found = results.get(row["i"]) or {}
                    raise RecoveryFailed(
                        "precondition-failed",
                        "startup-gate-failed",
                        f"the startup gate {row['edge']} did not pass in {row['timeout']}s "
                        f"({found.get('out') or 'no answer yet'})",
                        component=row["dependent"],
                        gate=row["target"],
                    )
            if pending:
                self.sleep(POLL_SECONDS)

    # --- hand-over -----------------------------------------------------

    def _handover(self, network: dict[str, Any]) -> None:
        """Take away what only the run needed; the recovered system stays."""
        self.check_abort()
        self._progress("cleanup", 95)
        for port_id, groups in network["port_groups"].items():
            self.box.set_port_groups(port_id, groups)
        self.handed_over = True
        if not teardown(self.box, self.temporary):
            logger.warning(
                "Recovery %s: could not delete temporary %s",
                self.operation,
                ", ".join(f"{len(v)} {k}" for k, v in self.temporary.items() if v),
            )
        self._settle_images()

    def _settle_images(self) -> None:
        """Delete the images the volumes were made from, or keep them as their
        bases where Glance refuses because the volumes are clones of them
        (Ceph-backed Glance and Cinder)."""
        for image_id in list(self.created["images"]):
            component, number = self.image_disks.get(image_id, ("disk", 0))
            try:
                self.box.delete_image(image_id)
                continue
            except sandbox.ImageInUse:
                name = f"{component}-disk-{number}-base"
            except Exception:
                logger.exception("Recovery %s: could not delete an image", self.operation)
                name = f"{component}-disk-{number}-base"
            try:
                self.box.keep_image(image_id, name)
            except Exception:
                logger.exception("Recovery %s: could not rename the base image %s", self.operation, name)
            logger.info(
                "Recovery %s: %s is a copy-on-write clone; its base image is kept as %s",
                self.operation,
                self._volume_name(component, number),
                name,
            )
            self.bases.append({"component": component, "disk": number, "image": name})
