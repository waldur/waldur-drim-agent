"""Break-glass recovery without Waldur: from the package store alone.

``waldur-drim-agent offline …`` lists, verifies and recovers packages
when Waldur is unreachable. It never builds a Waldur client. What Waldur
supplies online comes from elsewhere:

- **the command** is built from the package's own ``manifest.yaml`` (its
  recover gates, ``spec.gates`` or the earlier ``spec.recovery.gates``, and
  ``spec.profiles`` included) and the agent's
  configuration (store, target);
- **the trust anchor** that Waldur's ``indexChecksum`` gives online is, in
  order: ``--index-sha256``; or a validation report of that revision whose
  Ed25519 signature verifies against a key pinned in
  ``offline.trusted_report_keys`` and which names the same index SHA-256; or
  ``--trust-store``, recorded as a warning. Otherwise nothing is recovered;
- **gates** are cleared by the operator at the terminal (``interactive``),
  from a YAML file (``file``) or not at all (``skip``, recorded);
- **events** go to a JSON Lines log and to the terminal; the run's
  ``events.jsonl``, ``report.json`` and its signature are written into the
  package's prefix under ``recoveries/<run>/``, for Waldur to import later.

The recovery itself is ``recover.Recovery``, unchanged: the same checks, the
same teardown on failure or abort (Ctrl-C) unless ``keep_on_failure``.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import signal
import sys
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Optional

import yaml

from waldur_drim_agent import config as config_module
from waldur_drim_agent import failures, package, recover, sandbox, signing, validate
from waldur_drim_agent import gates as gates_module
from waldur_drim_agent.api import PROTOCOL_VERSION
from waldur_drim_agent.backup import Aborted, Precondition

logger = logging.getLogger(__name__)

REPORT_KIND = "DRIMOfflineRecoveryReport"
DISK = re.compile(r"^snapshots/vm/[^/]+/disk-\d+$")
NAME = re.compile(r"^[^\x00-\x1f]{1,100}$")
# What a gates file may say about a confirmation: never a value.
DECISION_KEYS = {"gate", "action", "by", "at", "secret", "comment"}
ACTIONS = {"approval": "approve", "secret": "confirm", "manual": "complete"}
EXIT_OK, EXIT_FAILED, EXIT_REFUSED, EXIT_UNTRUSTED, EXIT_ABORTED = 0, 1, 2, 3, 130


class Refused(Exception):
    """The offline run will not go ahead; nothing was made."""


def now() -> str:
    """The current time, ISO 8601 UTC."""
    return datetime.now(timezone.utc).isoformat()


# --- the store -------------------------------------------------------------


class Store:
    """One configured package store, by its configured endpoint and bucket only."""

    def __init__(self, store: config_module.StoreConfig, s3_factory: Callable[..., Any]) -> None:
        """Connect with the configured credentials."""
        if not store.endpoint:
            msg = f"the store {store.bucket!r} has no configured endpoint"
            raise Refused(msg)
        self.config = store
        self.client = s3_factory(
            store.endpoint, store.region or "", store.access_key, store.secret_key, store.verify_ssl
        )

    def reader(self, infosystem: str) -> package.PackageReader:
        """The packages of one infosystem."""
        try:
            return package.PackageReader(self.client, self.config.bucket, infosystem)
        except ValueError as e:
            raise Refused(str(e)) from e

    def complete(self, reader: package.PackageReader) -> list[tuple[str, bytes]]:
        """Revisions with their ``index.json``, oldest first; one still
        being written has no index yet and is left out."""
        found = []
        for revision in reader.revisions():
            try:
                found.append((revision, reader.read(revision, "index.json")))
            except Exception as e:
                if validate._missing(e):
                    continue
                raise
        return found


def pick_store(
    config: config_module.AgentConfig, wanted: Optional[str]
) -> config_module.StoreConfig:
    """The configured store named by uuid or bucket (the only one, when unnamed)."""
    if wanted:
        for store in config.stores:
            if wanted in (store.uuid, store.bucket):
                return store
        msg = f"no store {wanted!r} is configured"
        raise Refused(msg)
    if len(config.stores) != 1:
        msg = "name the store with --store"
        raise Refused(msg)
    return config.stores[0]


def pick_revision(store: Store, reader: package.PackageReader, wanted: str) -> tuple[str, bytes]:
    """``latest`` (the newest complete revision) or a named one, with its index."""
    if wanted != "latest" and not package.is_revision(wanted):
        msg = f"not a revision: {wanted!r}"
        raise Refused(msg)
    complete = store.complete(reader)
    if not complete:
        msg = "the store holds no complete package of this infosystem"
        raise Refused(msg)
    if wanted == "latest":
        return complete[-1]
    for revision, index in complete:
        if revision == wanted:
            return revision, index
    msg = f"no complete revision {wanted}"
    raise Refused(msg)


def reports(
    reader: package.PackageReader, revision: str, kind: str = "validations"
) -> list[dict[str, Any]]:
    """The signed reports under ``<revision>/<kind>/<run>/``, each with its
    bytes, signature, public key and the key's fingerprint."""
    found = []
    prefix = reader.key(revision, kind) + "/"
    for run in package.list_names(reader.client, reader.bucket, prefix):
        path = f"{kind}/{run}/report.json"
        if not package.is_artifact_path(path):
            continue
        try:
            data = reader.read(revision, path)
            signature = reader.read(revision, path + ".sig")
            public = reader.read(revision, path + ".pub")
        except Exception as e:
            if validate._missing(e):
                continue
            raise
        try:
            body = json.loads(data)
        except ValueError:
            continue
        found.append(
            {
                "run": run,
                "data": data,
                "signature": signature,
                "public": public,
                "fingerprint": signing.pem_fingerprint(public),
                "signed": signing.verify(public, data, signature),
                "body": body if isinstance(body, dict) else {},
            }
        )
    return found


# --- trust -----------------------------------------------------------------


def anchor(
    reader: package.PackageReader,
    infosystem: str,
    revision: str,
    index_sha: str,
    index_sha256: Optional[str],
    trusted_keys: list[str],
    trust_store: bool,
) -> dict[str, Any]:
    """What vouches for this index, else Refused (§9: Waldur's indexChecksum)."""
    if index_sha256:
        if index_sha256.lower() != index_sha:
            msg = "index.json does not match --index-sha256: the package is not the one you expect"
            raise Refused(msg)
        return {"anchor": "index-sha256", "warnings": []}
    trusted = set(trusted_keys)
    for report in reports(reader, revision):
        body = report["body"]
        if (
            report["signed"]
            and report["fingerprint"] in trusted
            and (body.get("package") or {}).get("indexSha256") == index_sha
            and body.get("revision") == revision
            and body.get("infosystemId") == infosystem
        ):
            warnings = []
            if body.get("verdict") != "passed":
                warnings.append(f"the vouching validation's verdict is {body.get('verdict')!r}")
            return {
                "anchor": "signed-validation-report",
                "validation": report["run"],
                "verdict": body.get("verdict"),
                "publicKeyFingerprint": report["fingerprint"],
                "warnings": warnings,
            }
    if trust_store:
        return {
            "anchor": "trust-store",
            "warnings": [
                "nothing vouched for the package: it was trusted because it is in the store "
                "(--trust-store); anyone able to write to the store could have changed it"
            ],
        }
    msg = (
        "nothing vouches for this package: give --index-sha256, pin a key whose validation "
        "report of this revision names its index (offline.trusted_report_keys), or --trust-store"
    )
    raise Refused(msg)


# --- verifying -------------------------------------------------------------


def verify_package(
    reader: package.PackageReader,
    revision: str,
    index: dict[str, Any],
    schema_path: Optional[str],
    say: Callable[[str], None],
) -> list[str]:
    """Every artifact against the index, disks streamed; the problems found."""
    problems = []
    artifacts = index.get("artifacts") or {}
    for path, entry in sorted(artifacts.items()):
        if not package.is_artifact_path(path):
            problems.append("the index names a path outside the package")
            continue
        try:
            if entry.get("compression", "none") == "none":
                data = reader.read(revision, path)
                if len(data) != entry.get("sizeBytes") or hashlib.sha256(
                    data
                ).hexdigest() != entry.get("sha256"):
                    problems.append(f"{path}: does not match the index")
                continue
            total = int(entry.get("uncompressedSizeBytes") or 0)
            last = [time.monotonic()]

            def progress(
                done: int, path: str = path, total: int = total, last: list = last
            ) -> None:
                if time.monotonic() - last[0] >= 10:  # noqa: PLR2004
                    last[0] = time.monotonic()
                    say(f"  {path}: {human(done)} of {human(total)}")

            for _ in validate.verified(reader.chunks(revision, path), path, entry, progress):
                pass
        except validate.ChecksumMismatch:
            problems.append(f"{path}: does not match the index")
            continue
        except Exception as e:
            if validate._missing(e):
                problems.append(f"{path}: missing")
                continue
            raise
        say(f"  {path}: ok")
    if "manifest.yaml" not in artifacts:
        problems.append("manifest.yaml: missing")
    elif schema_path and not any(p.startswith("manifest.yaml") for p in problems):
        import jsonschema  # noqa: PLC0415

        manifest = yaml.safe_load(reader.read(revision, "manifest.yaml"))
        schema = json.loads(Path(schema_path).read_text())
        errors = list(jsonschema.Draft202012Validator(schema).iter_errors(manifest))
        if errors:
            problems.append(f"manifest.yaml: {len(errors)} schema errors against {schema_path}")
    return problems


def human(size: float) -> str:
    """Bytes for people."""
    for unit in ("B", "KiB", "MiB", "GiB"):
        if size < 1024:  # noqa: PLR2004
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024
    return f"{size:.1f} TiB"


# --- the event sink --------------------------------------------------------


class LocalEmitter:
    """The protocol's events, numbered as for Waldur, to a JSON Lines file and
    the terminal instead."""

    def __init__(self, task_id: str, log: Path, say: Callable[[str], None]) -> None:
        """Append to ``log``."""
        self.task_id, self.say, self.seq = task_id, say, -1
        self.events: list[dict[str, Any]] = []
        self.log = log
        self.on_state: Optional[Callable[[dict[str, Any]], None]] = None
        self._started: dict[str, tuple[float, int]] = {}

    def __call__(self, event: str, **fields: Any) -> dict[str, Any]:
        """Record ``event``."""
        self.seq += 1
        payload = {
            "protocolVersion": PROTOCOL_VERSION,
            "taskId": self.task_id,
            "seq": self.seq,
            "event": event,
            "emittedAt": now(),
            **fields,
        }
        self.events.append(payload)
        with self.log.open("a") as out:
            out.write(json.dumps(payload) + "\n")
        self.say(self.describe(payload))
        if event == "state-changed" and self.on_state:
            self.on_state(payload)
        return {"applied": True}

    def describe(self, event: dict[str, Any]) -> str:
        """One line for people: stage, percent, component, disk, bytes, ETA."""
        kind = event["event"]
        if kind == "state-changed":
            return f"[{event['state']}] {event.get('instructionsRef', '')}".rstrip()
        if kind != "progress":
            extra = {k: v for k, v in event.items() if k in ("stage", "reasonCode", "detail")}
            return f"{kind} {json.dumps(extra) if extra else ''}".rstrip()
        detail = event.get("detail") or {}
        parts = [f"{event.get('stage')} {event.get('progressPercent', '')}%".strip()]
        if detail.get("component"):
            parts.append(detail["component"])
        if detail.get("artifact"):
            parts.append(detail["artifact"])
        if detail.get("step"):
            parts.append(detail["step"])
        if "bytesTotal" in detail:
            done, total = detail.get("bytesDone", 0), detail["bytesTotal"]
            parts.append(f"{human(done)}/{human(total)}")
            key = detail.get("artifact", "")
            if detail.get("step") == "reading":
                first = self._started.setdefault(key, (time.monotonic(), done))
                elapsed = time.monotonic() - first[0]
                if elapsed > 1 and done > first[1] and total > done:
                    rate = (done - first[1]) / elapsed
                    parts.append(f"ETA {int((total - done) / rate)}s")
        if "itemsTotal" in detail:
            parts.append(f"{detail.get('itemsDone', 0)}/{detail['itemsTotal']}")
        return " · ".join(parts)


# --- gates -----------------------------------------------------------------


def runbook_section(manifest: dict[str, Any], title: str) -> str:
    """The runbook's section for a gate, by its title."""
    text = str((manifest.get("metadata") or {}).get("runbook") or "")
    sections = re.split(r"(?m)^## ", text)
    for section in sections:
        heading = section.split("\n", 1)[0]
        if title and title in heading:
            return "## " + section.strip()
    return ""


def load_decisions(
    path: str, gates: list[dict[str, Any]], operator: str
) -> dict[str, list[dict[str, Any]]]:
    """A gates file, checked against every gate before anything is made."""
    data = yaml.safe_load(Path(path).read_text()) or {}
    rows = data.get("decisions") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        msg = "the gates file has no list of decisions"
        raise Refused(msg)
    by_gate: dict[str, list[dict[str, Any]]] = {g["id"]: [] for g in gates}
    for row in rows:
        if not isinstance(row, dict):
            msg = "a decision in the gates file is not a mapping"
            raise Refused(msg)
        extra = set(row) - DECISION_KEYS
        if extra:
            # Names only: a secret's value never goes into a file of ours.
            msg = f"the gates file says {sorted(extra)}; only {sorted(DECISION_KEYS)} are accepted"
            raise Refused(msg)
        if row.get("gate") not in by_gate:
            msg = f"the gates file names an unknown gate {row.get('gate')!r}"
            raise Refused(msg)
        if not NAME.match(str(row.get("by") or "")):
            msg = "every decision in the gates file says who made it (by)"
            raise Refused(msg)
        by_gate[row["gate"]].append(
            {
                "action": str(row.get("action") or ""),
                "by": str(row["by"]),
                "at": str(row.get("at") or now()),
                **({"secret": str(row["secret"])} if row.get("secret") else {}),
            }
        )
    for gate in gates:
        problem = unmet(gate, by_gate[gate["id"]], operator)
        if problem:
            msg = (
                f"the gates file does not clear gate {gate['id']} ({gate.get('title')}): {problem}"
            )
            raise Refused(msg)
    return by_gate


def unmet(gate: dict[str, Any], actions: list[dict[str, Any]], operator: str) -> Optional[str]:
    """What a gate still needs, or None when ``actions`` clear it."""
    kind = gate.get("kind")
    wanted = ACTIONS.get(str(kind))
    if any(a["action"] != wanted for a in actions):
        return f"a {kind} gate takes {wanted} decisions only"
    if kind == "approval":
        people = {a["by"] for a in actions if a["by"] != operator}
        need = int(gate.get("approvalsRequired") or 1)
        if len(people) < need:
            return f"{need} distinct approvers other than the operator, {len(people)} given"
        return None
    if kind == "secret":
        for name in gate.get("secrets") or []:
            people = {a["by"] for a in actions if a.get("secret") == name}
            need = int(gate.get("confirmationsRequired") or 1)
            if len(people) < need:
                return f"{need} custodians confirming {name}, {len(people)} given"
        unknown = {a.get("secret") for a in actions} - set(gate.get("secrets") or [])
        if unknown:
            return (
                f"confirmations of secrets the gate does not wait for: {sorted(map(str, unknown))}"
            )
        return None
    if not actions:
        return "nobody completed the step"
    return None


@contextmanager
def _interruptible() -> Iterator[None]:
    """Ctrl-C at a prompt raises KeyboardInterrupt, as normal."""
    previous = signal.getsignal(signal.SIGINT)
    try:
        signal.signal(signal.SIGINT, signal.default_int_handler)
    except ValueError:  # not the main thread (tests)
        yield
        return
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, previous)


class Gates:
    """Waldur's side of §9.6, at the terminal: who clears each gate, and when."""

    def __init__(  # noqa: PLR0913
        self,
        mode: str,
        manifest: dict[str, Any],
        operator: str,
        ask: Callable[[str], str],
        say: Callable[[str], None],
        decisions: Optional[dict[str, list[dict[str, Any]]]] = None,
    ) -> None:
        """Clear gates in ``mode``: interactive, file or skip."""
        self.mode, self.manifest, self.operator = mode, manifest, operator
        self.ask, self.say = ask, say
        self.decisions = decisions or {}
        self.gates = {g["id"]: g for g in recover.recovery_gates(manifest)}
        self.states = {gate_id: "pending" for gate_id in self.gates}
        self.record: dict[str, dict[str, Any]] = {}
        self.waiting: Optional[str] = None
        self.aborted = False

    def on_state(self, event: dict[str, Any]) -> None:
        """The recovery reports where it waits."""
        if event.get("state") == "WAITING_INPUT":
            self.waiting = str(event.get("instructionsRef") or "").rsplit("/", 1)[-1]
        else:
            self.waiting = None

    def section(self) -> list[dict[str, Any]]:
        """The command's ``gates`` section, deciding the waiting gate first."""
        if self.waiting and self.states.get(self.waiting) == "pending" and not self.aborted:
            self._decide(self.gates[self.waiting])
        return [
            {
                "id": gate_id,
                "position": gate["position"],
                **({"level": gate["level"]} if gate["position"] == "before-level" else {}),
                "kind": gate.get("kind"),
                "state": self.states[gate_id],
                "clearedAt": (self.record.get(gate_id) or {}).get("clearedAt"),
            }
            for gate_id, gate in self.gates.items()
        ]

    def _decide(self, gate: dict[str, Any]) -> None:
        entry: dict[str, Any] = {
            "gate": gate["id"],
            "title": gate.get("title", ""),
            "kind": gate.get("kind"),
            "position": gate.get("position"),
            **({"level": gate.get("level")} if gate.get("position") == "before-level" else {}),
            "openedAt": now(),
        }
        if self.mode == "skip":
            entry.update(decision="skipped", actions=[])
            self.say(
                f"Gate {gate.get('title')!r} ({gate.get('kind')}, {gates_module.label(gate)}) SKIPPED"
            )
        elif self.mode == "file":
            entry.update(decision="cleared", actions=self.decisions.get(gate["id"], []))
            self.say(f"Gate {gate.get('title')!r} cleared from the gates file")
        else:
            try:
                with _interruptible():
                    actions = self._interactive(gate)
            except (KeyboardInterrupt, EOFError):
                self.aborted = True
                entry.update(decision="aborted", actions=[])
                self.record[gate["id"]] = entry
                return
            entry.update(decision="cleared", actions=actions)
        entry["clearedAt"] = now()
        self.record[gate["id"]] = entry
        self.states[gate["id"]] = "cleared"

    def _name(self, prompt: str, taken: set[str]) -> str:
        while True:
            name = self.ask(prompt).strip()
            if not NAME.match(name):
                self.say("  A name, please.")
            elif name == self.operator and "approver" in prompt:
                self.say("  Whoever runs the recovery does not count as an approver.")
            elif name in taken:
                self.say(f"  {name} is already counted; each person counts once.")
            else:
                return name

    def _interactive(self, gate: dict[str, Any]) -> list[dict[str, Any]]:
        kind = gate.get("kind")
        self.say("")
        self.say(f"=== Gate: {gate.get('title')} ({kind}, {gates_module.label(gate)}) ===")
        section = runbook_section(self.manifest, str(gate.get("title") or ""))
        if section:
            self.say(section)
        actions: list[dict[str, Any]] = []
        if kind == "approval":
            need = int(gate.get("approvalsRequired") or 1)
            taken: set[str] = set()
            for number in range(1, need + 1):
                name = self._name(f"Name of approver {number} of {need}: ", taken)
                taken.add(name)
                actions.append({"action": "approve", "by": name, "at": now()})
        elif kind == "secret":
            need = int(gate.get("confirmationsRequired") or 1)
            self.say(
                "Custodians supply each secret on the target themselves; type only their names."
            )
            for secret in gate.get("secrets") or []:
                taken = set()
                for number in range(1, need + 1):
                    name = self._name(
                        f"Custodian {number} of {need} who supplied {secret}: ", taken
                    )
                    taken.add(name)
                    actions.append({"action": "confirm", "secret": secret, "by": name, "at": now()})
        else:
            while self.ask("Type DONE once the step is complete: ").strip() != "DONE":
                self.say("  Not confirmed.")
            name = self._name("Who completed it: ", set())
            actions.append({"action": "complete", "by": name, "at": now()})
        return actions


# --- recovering ------------------------------------------------------------


class Offline:
    """The ``offline`` commands."""

    def __init__(  # noqa: PLR0913
        self,
        config: config_module.AgentConfig,
        s3_factory: Optional[Callable[..., Any]] = None,
        recovery_factory: Optional[Callable[..., Any]] = None,
        ask: Callable[[str], str] = input,
        say: Optional[Callable[[str], None]] = None,
        sleep: Optional[Callable[[float], None]] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        """Only the configuration; never a Waldur client."""
        self.config = config
        self.s3_factory = s3_factory or package.s3_client
        self.recovery_factory = recovery_factory or self._target_box
        self.ask = ask
        self.say = say or (lambda line: print(line, flush=True))  # noqa: T201
        self.sleep, self.clock = sleep, clock
        # Ctrl-C, for tests: the same as the signal handler.
        self.interrupt: Callable[[], None] = lambda: None

    def _target_box(self, operation: str, target: config_module.RecoveryTargetConfig) -> Any:
        return sandbox.RecoveryTarget(
            operation,
            self.config.openstack.cloud,
            project_id=target.project_id,
            scoped_cloud=target.cloud,
        )

    # --- list ---

    def packages(
        self, store_name: Optional[str] = None, infosystem: Optional[str] = None
    ) -> list[dict[str, Any]]:
        """Every complete revision in the store(s), with its validation."""
        stores = [pick_store(self.config, store_name)] if store_name else list(self.config.stores)
        rows = []
        for config_store in stores:
            store = Store(config_store, self.s3_factory)
            systems = (
                [infosystem]
                if infosystem
                else package.infosystems(store.client, config_store.bucket)
            )
            for system in systems:
                reader = store.reader(system)
                for revision, index_bytes in store.complete(reader):
                    index = json.loads(index_bytes)
                    artifacts = index.get("artifacts") or {}
                    validations = reports(reader, revision)
                    newest = (
                        max(validations, key=lambda r: str(r["body"].get("finishedAt") or ""))
                        if validations
                        else None
                    )
                    rows.append(
                        {
                            "store": config_store.uuid or config_store.bucket,
                            "infosystem": system,
                            "revision": revision,
                            "created": revision,
                            "indexSha256": hashlib.sha256(index_bytes).hexdigest(),
                            "sizeBytes": sum(
                                int(a.get("sizeBytes") or 0) for a in artifacts.values()
                            )
                            + len(index_bytes),
                            "disks": len([p for p in artifacts if DISK.match(p)]),
                            "validation": {
                                "run": newest["run"],
                                "verdict": newest["body"].get("verdict"),
                                "signed": newest["signed"],
                                "publicKeyFingerprint": newest["fingerprint"],
                                "trusted": newest["fingerprint"]
                                in self.config.offline.trusted_report_keys,
                            }
                            if newest
                            else None,
                        }
                    )
        for row in rows:
            check = row["validation"]
            self.say(
                f"{row['store']}  {row['infosystem']}  {row['revision']}  sha256:{row['indexSha256']}  "
                f"{human(row['sizeBytes'])}  {row['disks']} disks  "
                + (
                    f"validation {check['verdict']}"
                    + (" (signed, trusted key)" if check["signed"] and check["trusted"] else "")
                    + ("" if check["signed"] else " (SIGNATURE INVALID)")
                    if check
                    else "not validated"
                )
            )
        return rows

    # --- verify ---

    def verify(  # noqa: PLR0913
        self,
        store_name: Optional[str],
        infosystem: str,
        revision: str = "latest",
        index_sha256: Optional[str] = None,
        trust_store: bool = False,
    ) -> int:
        """Check every artifact without restoring; the exit code."""
        store = Store(pick_store(self.config, store_name), self.s3_factory)
        reader = store.reader(infosystem)
        revision, index_bytes = pick_revision(store, reader, revision)
        index_sha = hashlib.sha256(index_bytes).hexdigest()
        problem = package.identity_problem(json.loads(index_bytes), infosystem, revision)
        if problem:
            raise Refused(problem)
        self.say(f"{infosystem} {revision}: index.json sha256 {index_sha}")
        try:
            trust: Optional[dict[str, Any]] = anchor(
                reader,
                infosystem,
                revision,
                index_sha,
                index_sha256,
                self.config.offline.trusted_report_keys,
                trust_store,
            )
        except Refused as e:
            if index_sha256:
                self.say(f"REFUSED: {e}")
                return EXIT_FAILED
            trust = None
            self.say(f"Not anchored: {e}")
        problems = verify_package(
            reader, revision, json.loads(index_bytes), self.config.schema_path, self.say
        )
        if not self.config.schema_path:
            self.say("No schema_path is configured: the manifest's schema is not checked")
        for problem in problems:
            self.say(f"MISMATCH {problem}")
        if problems:
            return EXIT_FAILED
        if trust is None:
            self.say("Intact, but nothing vouches that it is the package you expect.")
            return EXIT_UNTRUSTED
        self.say(f"Intact; trusted by {trust['anchor']}")
        for warning in trust["warnings"]:
            self.say(f"WARNING: {warning}")
        return EXIT_OK

    # --- recover ---

    def recover(  # noqa: C901, PLR0912, PLR0913, PLR0915
        self,
        store_name: Optional[str],
        infosystem: str,
        target_name: str,
        revision: str = "latest",
        gates_mode: str = "interactive",
        gates_file: Optional[str] = None,
        index_sha256: Optional[str] = None,
        trust_store: bool = False,
        waldur_is_unavailable: bool = False,
        operator: Optional[str] = None,
        verify_first: bool = True,
    ) -> int:
        """Recover into a configured target; the exit code."""
        if not waldur_is_unavailable:
            msg = "an offline recovery bypasses Waldur and its gates: confirm with --yes-waldur-is-unavailable"
            raise Refused(msg)
        if gates_mode not in ("interactive", "file", "skip"):
            msg = f"unknown gates mode {gates_mode!r}"
            raise Refused(msg)
        settings = self.config.recovery
        if settings is None:
            msg = "recovery is not configured"
            raise Refused(msg)
        target = settings.targets.get(target_name)
        if target is None:
            msg = f"no recovery target {target_name!r} is configured"
            raise Refused(msg)
        if not self.config.signing_key_path:
            msg = "no signing_key_path: an offline recovery's report must be signed"
            raise Refused(msg)
        try:
            signer = signing.Signer.load(self.config.signing_key_path)
        except signing.SigningKeyError as e:
            raise Refused(str(e)) from e
        config_store = pick_store(self.config, store_name)
        store = Store(config_store, self.s3_factory)
        reader = store.reader(infosystem)
        revision, index_bytes = pick_revision(store, reader, revision)
        index_sha = hashlib.sha256(index_bytes).hexdigest()
        problem = package.identity_problem(json.loads(index_bytes), infosystem, revision)
        if problem:
            raise Refused(problem)
        trust = anchor(
            reader,
            infosystem,
            revision,
            index_sha,
            index_sha256,
            self.config.offline.trusted_report_keys,
            trust_store,
        )
        # The manifest, checked against the anchored index before it is used.
        index = json.loads(index_bytes)
        entry = (index.get("artifacts") or {}).get("manifest.yaml") or {}
        manifest_bytes = reader.read(revision, "manifest.yaml")
        if hashlib.sha256(manifest_bytes).hexdigest() != entry.get("sha256"):
            msg = "manifest.yaml does not match the index"
            raise Refused(msg)
        manifest = yaml.safe_load(manifest_bytes)
        try:
            gate_list = recover.recovery_gates(manifest)
        except Precondition as e:
            raise Refused(str(e)) from e
        if gate_list and gates_mode == "interactive" and not operator:
            operator = self._ask_name("Your name (the operator running this recovery): ")
        operator = operator or "unknown operator"
        decisions = (
            load_decisions(gates_file, gate_list, operator)
            if gates_mode == "file" and gates_file
            else None
        )
        if gates_mode == "file" and not gates_file:
            msg = "--gates file needs --gates-file"
            raise Refused(msg)
        warnings = list(trust["warnings"])
        if not verify_first:
            warnings.append("the disks were not verified before the restore (--no-verify-first)")
        if gates_mode == "skip" and gate_list:
            warnings.append(f"{len(gate_list)} recovery gates were skipped (--gates skip)")

        run = uuid.uuid4().hex
        log_dir = Path(self.config.offline.log_dir)
        log_dir.mkdir(parents=True, exist_ok=True)
        emitter = LocalEmitter(run, log_dir / f"drim-recovery-{run}.jsonl", self.say)
        gates = Gates(gates_mode, manifest, operator, self.ask, self.say, decisions)
        emitter.on_state = gates.on_state
        command = {
            "protocolVersion": PROTOCOL_VERSION,
            "taskId": run,
            "infosystemId": infosystem,
            "operation": "recover",
            "parameters": {
                "revision": revision,
                "indexChecksum": index_sha,
                "profile": target_name,
            },
            "requestedBy": f"offline:{operator}",
            "state": "RUNNING",
            "store": {"bucket": config_store.bucket, "endpoint": config_store.endpoint},
            "manifest": manifest,
        }

        interrupted = {"flag": False}

        def read_command() -> dict[str, Any]:
            result = dict(command)
            result["gates"] = gates.section()
            result["parameters"] = {
                **command["parameters"],
                "abortRequested": interrupted["flag"] or gates.aborted,
            }
            return result

        def on_interrupt(signum: int, frame: Any) -> None:
            if interrupted["flag"]:
                raise KeyboardInterrupt
            interrupted["flag"] = True
            self.say("Aborting: tearing down what was made (Ctrl-C again to stop at once)")

        recovery = recover.Recovery(
            command,
            self.recovery_factory(run, target),
            store.client,
            emitter,
            read_command,
            settings,
            target,
            settings.parallel_restores or self.config.parallel_disks,
            **({"sleep": self.sleep} if self.sleep else {}),
            clock=self.clock,
            verify_first=verify_first,
        )
        started_at, t0 = now(), time.monotonic()
        outcome: dict[str, Any] = {"status": "completed"}
        recovered = None
        previous = None
        try:
            previous = signal.signal(signal.SIGINT, on_interrupt)
        except ValueError:  # not the main thread (tests)
            previous = None
        self.interrupt = lambda: on_interrupt(signal.SIGINT, None)
        try:
            emitter("accepted")
            emitter("started", stage="restore")
            recovered = recovery.run()
            emitter("completed")
        except (Aborted, KeyboardInterrupt):
            incident = failures.incident(run)
            logger.error("Offline recovery %s aborted by the operator, incident %s", run, incident)
            detail = {"cause": "operator-abort", "incident": incident}
            outcome = {"status": "aborted", "reasonCode": "aborted", **detail, "detail": detail}
            emitter("aborted", detail=detail)
        except Exception as e:
            reason, detail = failures.report(e, run, "recover", logger)
            outcome = {
                "status": "failed",
                "reasonCode": reason,
                "cause": detail["cause"],
                "incident": detail["incident"],
                "detail": detail,
            }
            emitter("failed", reasonCode=reason, detail=detail)
        finally:
            if previous is not None:
                signal.signal(signal.SIGINT, previous)
        warnings.extend(recovery.warnings)
        report = {
            "kind": REPORT_KIND,
            "reportVersion": "1",
            "run": run,
            "infosystemId": infosystem,
            "revision": revision,
            "package": {
                "indexSha256": index_sha,
                "store": config_store.uuid or config_store.bucket,
            },
            "target": {
                "profile": target_name,
                "projectId": target.project_id,
                "cloud": target.cloud,
            },
            "trust": {k: v for k, v in trust.items() if k != "warnings"},
            "operator": operator,
            "gates": [
                gates.record.get(
                    g["id"], {"gate": g["id"], "title": g.get("title"), "decision": "not-reached"}
                )
                for g in gate_list
            ],
            "gatesMode": gates_mode,
            "outcome": outcome,
            "recovered": recovered,
            "startedAt": started_at,
            "finishedAt": now(),
            "durationSeconds": round(time.monotonic() - t0, 1),
            "warnings": warnings,
            "producer": {"name": "waldur-drim-agent (offline)", "version": _version()},
            "signature": {
                "algorithm": signing.ALGORITHM,
                "publicKeyFingerprint": signer.fingerprint(),
            },
        }
        self._write_report(reader, revision, run, report, emitter, signer, log_dir)
        self.say(
            f"Recovery {run}: {outcome['status']}"
            + (
                f" ({outcome['cause']}, incident {outcome['incident']})"
                if outcome.get("cause")
                else ""
            )
        )
        for warning in warnings:
            self.say(f"WARNING: {warning}")
        if outcome["status"] == "failed" and recovery.clone_started is None:
            # Caught before anything was made: refused, as a bad anchor is.
            return EXIT_REFUSED
        return {"completed": EXIT_OK, "aborted": EXIT_ABORTED}.get(outcome["status"], EXIT_FAILED)

    def _ask_name(self, prompt: str) -> str:
        while True:
            name = self.ask(prompt).strip()
            if NAME.match(name):
                return name

    def _write_report(  # noqa: PLR0913
        self,
        reader: package.PackageReader,
        revision: str,
        run: str,
        report: dict[str, Any],
        emitter: LocalEmitter,
        signer: signing.Signer,
        log_dir: Path,
    ) -> None:
        """Into the package's prefix, and a local copy beside the event log."""
        data = json.dumps(report, indent=2).encode()
        events = "".join(json.dumps(e) + "\n" for e in emitter.events).encode()
        files = {
            "events.jsonl": (events, "application/jsonl"),
            "report.json": (data, "application/json"),
            "report.json.sig": (signer.sign(data), "application/octet-stream"),
            "report.json.pub": (signer.public_pem(), "application/x-pem-file"),
        }
        local = log_dir / f"drim-recovery-{run}"
        local.mkdir(parents=True, exist_ok=True)
        for name, (content, _) in files.items():
            (local / name).write_bytes(content)
        try:
            for name, (content, content_type) in files.items():
                reader.put(revision, f"recoveries/{run}/{name}", content, content_type)
            self.say(
                f"Report: {reader.key(revision, f'recoveries/{run}/report.json')} (and {local})"
            )
        except Exception:
            logger.exception("Could not write the report into the store; it is in %s", local)

    # --- base images ---

    def cleanup_bases(self, target_name: str) -> int:
        """Delete the base images recoveries kept in a target, where no
        volume clones from them any more; 0 when none is left."""
        settings = self.config.recovery
        target = settings.targets.get(target_name) if settings else None
        if target is None:
            msg = f"no recovery target {target_name!r} is configured"
            raise Refused(msg)
        box = self.recovery_factory("cleanup-bases", target)
        box.open()
        left = 0
        for image_id, name in box.base_images():
            try:
                box.delete_image(image_id)
            except sandbox.ImageInUse:
                left += 1
                self.say(f"{name}: still the base of a volume; kept")
                continue
            self.say(f"{name}: deleted")
        if not left:
            self.say("No base images left.")
        return EXIT_OK if not left else EXIT_FAILED

    # --- reconcile ---

    def reconcile(self, store_name: Optional[str], infosystem: str) -> list[dict[str, Any]]:
        """The offline recoveries in the store, for Waldur to import."""
        store = Store(pick_store(self.config, store_name), self.s3_factory)
        reader = store.reader(infosystem)
        own = None
        if self.config.signing_key_path:
            try:
                own = signing.Signer.load(self.config.signing_key_path).fingerprint()
            except signing.SigningKeyError:
                own = None
        found = []
        for revision in reader.revisions():
            for report in reports(reader, revision, "recoveries"):
                body = report["body"]
                if body.get("kind") != REPORT_KIND:
                    continue
                row = {
                    "run": report["run"],
                    "revision": revision,
                    "outcome": (body.get("outcome") or {}).get("status"),
                    "cause": (body.get("outcome") or {}).get("cause"),
                    "incident": (body.get("outcome") or {}).get("incident"),
                    "target": (body.get("target") or {}).get("profile"),
                    "trust": (body.get("trust") or {}).get("anchor"),
                    "startedAt": body.get("startedAt"),
                    "finishedAt": body.get("finishedAt"),
                    "gates": [
                        {"gate": g.get("gate"), "decision": g.get("decision")}
                        for g in body.get("gates") or []
                    ],
                    "report": f"recoveries/{report['run']}/report.json",
                    "reportSha256": hashlib.sha256(report["data"]).hexdigest(),
                    "signed": report["signed"],
                    "publicKeyFingerprint": report["fingerprint"],
                    "signedByThisAgent": report["fingerprint"] == own,
                }
                found.append(row)
                self.say(json.dumps(row))
        if not found:
            self.say("No offline recoveries in the store for this infosystem.")
        return found


def _version() -> str:
    from waldur_drim_agent.agent import producer_version  # noqa: PLC0415

    return producer_version()


def main(args: Any, config: config_module.AgentConfig) -> int:
    """Run one ``offline`` subcommand."""
    tool = Offline(config)
    try:
        if args.offline == "list":
            tool.packages(args.store, args.infosystem)
            return EXIT_OK
        if args.offline == "verify":
            return tool.verify(
                args.store, args.infosystem, args.revision, args.index_sha256, args.trust_store
            )
        if args.offline == "recover":
            return tool.recover(
                args.store,
                args.infosystem,
                args.target,
                args.revision,
                args.gates,
                args.gates_file,
                args.index_sha256,
                args.trust_store,
                args.yes_waldur_is_unavailable,
                args.operator,
                not args.no_verify_first,
            )
        if args.offline == "cleanup-bases":
            return tool.cleanup_bases(args.target)
        if args.offline == "reconcile":
            tool.reconcile(args.store, args.infosystem)
            return EXIT_OK
    except Refused as e:
        print(f"REFUSED: {e}", file=sys.stderr)  # noqa: T201
        return EXIT_REFUSED
    return EXIT_REFUSED


def add_parser(commands: Any) -> None:
    """The ``offline`` subcommands."""
    import argparse  # noqa: PLC0415

    offline = commands.add_parser(
        "offline", help="break-glass: list, verify and recover packages without Waldur"
    )
    sub = offline.add_subparsers(dest="offline", required=True)

    def common(parser: Any, infosystem_required: bool = True) -> None:
        parser.add_argument(
            "-c", "--config", default=argparse.SUPPRESS, help="the agent's YAML configuration"
        )
        parser.add_argument(
            "--store", help="the store, by uuid or bucket (the only one when omitted)"
        )
        parser.add_argument(
            "--infosystem", required=infosystem_required, help="the infosystem's id in the store"
        )

    listing = sub.add_parser("list", help="infosystems and complete revisions in the store(s)")
    common(listing, infosystem_required=False)
    verify = sub.add_parser("verify", help="check every artifact of a revision, restoring nothing")
    common(verify)
    recovering = sub.add_parser("recover", help="recover a revision into a configured target")
    common(recovering)
    for parser in (verify, recovering):
        parser.add_argument(
            "--revision", default="latest", help="a revision, or latest (the newest complete one)"
        )
        parser.add_argument(
            "--index-sha256", help="the SHA-256 of index.json you expect (the trust anchor)"
        )
        parser.add_argument(
            "--trust-store",
            action="store_true",
            help="trust the store when nothing else vouches (recorded)",
        )
    recovering.add_argument(
        "--target", required=True, help="the recovery target (DR profile slug) in the config"
    )
    recovering.add_argument(
        "--gates", default="interactive", choices=("interactive", "file", "skip")
    )
    recovering.add_argument("--gates-file", help="the YAML of gate decisions, for --gates file")
    recovering.add_argument("--operator", help="who runs the recovery (asked when omitted)")
    recovering.add_argument(
        "--yes-waldur-is-unavailable", action="store_true", help="confirm Waldur is down"
    )
    recovering.add_argument(
        "--no-verify-first",
        action="store_true",
        help="check disks while they restore instead of in full beforehand (recorded as a warning)",
    )
    reconcile = sub.add_parser(
        "reconcile", help="the offline recoveries in the store, for Waldur to import"
    )
    common(reconcile)
    bases = sub.add_parser(
        "cleanup-bases",
        help="delete the base images recoveries kept, once no volume clones from them",
    )
    bases.add_argument(
        "-c", "--config", default=argparse.SUPPRESS, help="the agent's YAML configuration"
    )
    bases.add_argument(
        "--target", required=True, help="the recovery target (DR profile slug) in the config"
    )
