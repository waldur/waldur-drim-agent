"""A validation: a package revision restored in isolation and checked (§8).

The four levels run in order, each timed:

1. **package** — ``index.json`` (against the checksum Waldur expects, when it
   names one), every small artifact's size and SHA-256, and each disk's
   compressed and raw SHA-256 *while it streams into Glance*: the artifact is
   read once, and it is checked before anything is restored from it (§8.1).
   A disk whose bytes do not match never becomes a volume.
2. **infrastructure** — per disk a volume from its image; per VM a server
   booted from its root volume with its data volumes in disk order, on the
   smallest flavor that meets its requirements, level by level in boot order.
   A VM passes when it is ACTIVE and its console shows the guest booted; a
   guest that writes nothing to its console is ``inconclusive``.
3. **connectivity** — the manifest's tcp checks, positive and negative, run by
   probe VMs. A probe stands in for the check's ``from`` component: it gets
   that component's security groups (recreated from ``topology``) on that
   component's networks. A *control* probe that every restored port admits
   first establishes which targets listen; a negative check is ``passed``
   only for a listening target, otherwise ``inconclusive`` (§8.2a).
4. **application** — the policy's http and tcp checks, from the control probe
   (or the named component); ``script`` checks are ``skipped``: the service
   has no access inside the guests.

Networks have no router and no gateway (``isolation: strict``); every
resource is deleted on every exit path (§8.3), and carries the operation so
``cleanup`` can find what a dead run left.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import logging
import math
import re
import threading
import time
import zlib
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Callable, Optional

import yaml

from waldur_site_agent_drim import package, sandbox
from waldur_site_agent_drim.backup import Aborted, Precondition
from waldur_site_agent_drim.signing import ALGORITHM, Signer

logger = logging.getLogger(__name__)

PASSED, FAILED, INCONCLUSIVE, SKIPPED = "passed", "failed", "inconclusive", "skipped"
LEVELS = ("package", "infrastructure", "connectivity", "application")
CONTROL = "dr-service"
GIB = 1024**3
# Decompressed bytes handed on at a time: a run of zeros compresses about a
# thousandfold, so a 4 MiB read must not be inflated in one go.
INFLATE_BYTES = 8 * 1024 * 1024
PROGRESS_SECONDS = 10
POLL_SECONDS = 5
# A guest that has written nothing to its console by then is not going to.
SILENT_CONSOLE_SECONDS = 180
DEFAULT_CHECK_TIMEOUT = 120
NEGATIVE_WINDOW = 20
POOL_LIMIT = 65536

# What a booted guest writes to its serial console.
BOOTED = (
    re.compile(r"\blogin:\s*$", re.MULTILINE),
    re.compile(r"Cloud-init v\. \S+ finished"),
    re.compile(r"Reached target .*(Multi-User System|multi-user|Graphical Interface)"),
)
BOOT_FAILED = (
    re.compile(r"Kernel panic"),
    re.compile(r"emergency mode", re.IGNORECASE),
    re.compile(r"Give root password for maintenance"),
    re.compile(r"No bootable device"),
    re.compile(r"Boot failed", re.IGNORECASE),
)

PROBE_SCRIPT = r"""
import json, socket, threading, time, urllib.error, urllib.request

def say(kind, **fields):
    line = "DRIM-" + kind + (" " + json.dumps(fields, separators=(",", ":")) if fields else "")
    for target in ("/dev/ttyS0", "/dev/console"):
        try:
            with open(target, "w") as console:
                console.write(line + "\n")
            break
        except OSError:
            continue

def tcp(host, port, timeout=5):
    try:
        socket.create_connection((host, port), timeout=timeout).close()
        return "open", None
    except ConnectionRefusedError:
        return "refused", None
    except socket.timeout:
        return "timeout", None
    except OSError:
        return "unreachable", None

def http(host, port, path, timeout=5):
    try:
        with urllib.request.urlopen("http://%s:%d%s" % (host, port, path), timeout=timeout) as r:
            return "open", r.status
    except urllib.error.HTTPError as e:
        return "open", e.code
    except urllib.error.URLError as e:
        reason = e.reason
        if isinstance(reason, ConnectionRefusedError):
            return "refused", None
        if isinstance(reason, socket.timeout):
            return "timeout", None
        return "unreachable", None
    except socket.timeout:
        return "timeout", None
    except OSError:
        return "unreachable", None

def run(check):
    deadline = time.time() + check["timeout"]
    seen = None
    while True:
        if check["kind"] == "http":
            outcome, status = http(check["host"], check["port"], check.get("path") or "/")
        else:
            outcome, status = tcp(check["host"], check["port"])
        if check["expect"] == "blocked":
            # Any success in the window counts against a negative check.
            if outcome == "open":
                seen = (outcome, status)
                break
            seen = seen if seen and seen[0] == "refused" else (outcome, status)
        else:
            seen = (outcome, status)
            if outcome == "open" and (check["kind"] != "http" or status == check.get("expectStatus")):
                break
        if time.time() >= deadline:
            break
        time.sleep(3)
    say("RESULT", i=check["i"], outcome=seen[0], status=seen[1])

def main():
    with open("/run/drim/probe.json") as source:
        plan = json.load(source)
    say("PROBE")
    threads = [threading.Thread(target=run, args=(c,)) for c in plan["checks"]]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    say("DONE")

main()
"""


class ChecksumMismatch(Exception):
    """An artifact's bytes are not what the index says."""

    def __init__(self, path: str) -> None:
        """Name the artifact."""
        super().__init__(path)
        self.path = path


class _Stopped(Exception):
    """Another disk failed or the run was aborted; this one stops quietly."""


class Check:
    """One check's outcome."""

    def __init__(
        self,
        level: str,
        name: str,
        verdict: str,
        mode_achieved: Optional[str] = None,
        **evidence: Any,
    ) -> None:
        """A verdict, and what it rests on for the report (no ids, no addresses)."""
        self.level, self.name, self.verdict = level, name, verdict
        self.mode_achieved = mode_achieved
        self.evidence = evidence

    def summary(self) -> dict[str, Any]:
        """As the ``validation-summary`` event carries it."""
        row = {"level": self.level, "name": self.name, "verdict": self.verdict}
        if self.mode_achieved:
            row["modeAchieved"] = self.mode_achieved
        return row

    def report(self) -> dict[str, Any]:
        """As the signed report carries it."""
        row = {"name": self.name, "verdict": self.verdict}
        if self.mode_achieved:
            row["modeAchieved"] = self.mode_achieved
        row.update(self.evidence)
        return row


def aggregate(verdicts: list[str]) -> str:
    """Failed beats inconclusive beats passed; nothing run is skipped."""
    ran = [v for v in verdicts if v != SKIPPED]
    if not ran:
        return SKIPPED
    if FAILED in ran:
        return FAILED
    if INCONCLUSIVE in ran:
        return INCONCLUSIVE
    return PASSED


def check_name(check: dict[str, Any]) -> str:
    """A check's name from the manifest's own words: type, components, port."""
    kind = check.get("type", "check")
    if kind in ("checksum", "manifest-schema"):
        return kind
    if kind in ("tcp", "http"):
        arrow = "-/->" if check.get("expect") == "blocked" else "->"
        return f"{kind} {check.get('from') or CONTROL} {arrow} {check.get('target', '')}"
    subject = check.get("target") or check.get("runOn") or ""
    return f"{kind} {subject}".strip()


def parse_target(target: str, kind: str) -> tuple[str, Optional[int], str]:
    """``name[:port][/path]`` as component, port and path."""
    path = "/"
    if "/" in target:
        target, rest = target.split("/", 1)
        path = "/" + rest
    name, _, port = target.partition(":")
    if port.isdigit():
        return name, int(port), path
    return name, (80 if kind == "http" else None), path


def read_probe(text: str) -> tuple[dict[int, dict[str, Any]], bool]:
    """A probe's results so far, and whether it finished."""
    results: dict[int, dict[str, Any]] = {}
    done = False
    for line in (text or "").splitlines():
        start = line.find("DRIM-")
        if start < 0:
            continue
        kind, _, payload = line[start + 5 :].partition(" ")
        if kind == "DONE":
            done = True
        elif kind == "RESULT":
            try:
                fields = json.loads(payload)
            except ValueError:
                continue
            if isinstance(fields, dict) and isinstance(fields.get("i"), int):
                results[fields["i"]] = fields
    return results, done


def boot_state(text: str) -> Optional[str]:
    """``booted``, ``failed`` or None (still booting, or nothing to tell)."""
    for pattern in BOOT_FAILED:
        if pattern.search(text):
            return "failed"
    for pattern in BOOTED:
        if pattern.search(text):
            return "booted"
    return None


def probe_user_data(checks: list[dict[str, Any]]) -> str:
    """The cloud-config of a probe VM that runs ``checks``."""
    plan = json.dumps({"checks": checks}, separators=(",", ":"))
    return "\n".join(
        [
            "#cloud-config",
            "write_files:",
            "  - path: /run/drim/probe.json",
            "    permissions: '0600'",
            "    encoding: b64",
            f"    content: {base64.b64encode(plan.encode()).decode()}",
            "  - path: /run/drim/probe.py",
            "    permissions: '0700'",
            "    encoding: b64",
            f"    content: {base64.b64encode(PROBE_SCRIPT.encode()).decode()}",
            "runcmd:",
            "  - [python3, /run/drim/probe.py]",
            "",
        ]
    )


def allocation_pools(cidr: str, reserved: set[str]) -> Optional[list[dict[str, str]]]:
    """The subnet's hosts without ``reserved``, so DHCP never takes them."""
    network = ipaddress.ip_network(cidr, strict=False)
    if not reserved or network.num_addresses > POOL_LIMIT:
        return None
    pools: list[dict[str, str]] = []
    start = last = None
    first = next(iter(network.hosts()))
    for host in network.hosts():
        if str(host) in reserved or host == first:
            # The first host is where a gateway would be: kept free too.
            if start is not None:
                pools.append({"start": str(start), "end": str(last)})
                start = None
            continue
        if start is None:
            start = host
        last = host
    if start is not None:
        pools.append({"start": str(start), "end": str(last)})
    return pools or None


def teardown(box: Any, created: dict[str, list[str]]) -> bool:
    """Delete what a run made, servers first; True when all of it is gone."""
    clean = True
    for kind in sandbox.KINDS:
        remaining = list(created.get(kind) or [])
        # Groups may reference each other; a second pass takes the rest.
        for _ in range(2 if kind == "groups" else 1):
            failed = []
            for resource_id in remaining:
                try:
                    box.delete(kind, resource_id)
                except Exception:
                    logger.exception("Could not delete %s %s", kind, resource_id)
                    failed.append(resource_id)
            remaining = failed
            if not remaining:
                break
        created[kind] = remaining
        clean = clean and not remaining
    return clean


class Validation:
    """One validation run."""

    def __init__(  # noqa: PLR0913
        self,
        command: dict[str, Any],
        box: Any,
        s3: Any,
        emit: Callable[..., Any],
        abort_requested: Callable[[], bool],
        producer_version: str,
        signer: Signer,
        settings: Any,
        parallel_restores: int = 4,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        """Prepare a run of ``command`` in ``box`` (a ``Sandbox``)."""
        self.command = command
        self.operation = command["taskId"]
        self.box, self.s3, self.emit = box, s3, emit
        self.abort_requested = abort_requested
        self.producer_version = producer_version
        self.signer = signer
        self.settings = settings
        self.parallel_restores = max(1, parallel_restores)
        self.sleep = sleep
        self.prefix = sandbox.prefix(self.operation)
        self.created: dict[str, list[str]] = {kind: [] for kind in sandbox.KINDS}
        self.checks: list[Check] = []
        self.durations: dict[str, float] = {}
        self.artifacts: list[dict[str, Any]] = []
        self.group_fidelity: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._percent = 0
        self._stop = threading.Event()
        self.clone_started: Optional[float] = None

    # --- plumbing ------------------------------------------------------

    def check_abort(self) -> None:
        """Stop if Waldur asked to."""
        if self.abort_requested():
            raise Aborted

    def _made(self, kind: str, resource_id: str) -> str:
        with self._lock:
            if self.clone_started is None:
                self.clone_started = time.monotonic()
            self.created[kind].append(resource_id)
        return resource_id

    def _progress(self, stage: str, percent: int, **detail: Any) -> None:
        with self._lock:
            self._percent = max(self._percent, min(99, percent))
            fields: dict[str, Any] = {"stage": stage, "progressPercent": self._percent}
            if detail:
                fields["detail"] = detail
            self.emit("progress", **fields)

    def _add(self, check: Check) -> Check:
        names = {c.name for c in self.checks}
        if check.name in names:
            n = 2
            while f"{check.name} #{n}" in names:
                n += 1
            check.name = f"{check.name} #{n}"
        self.checks.append(check)
        return check

    def _name(self, *parts: str) -> str:
        return (self.prefix + "-".join(parts))[:255]

    # --- the run -------------------------------------------------------

    def run(self) -> dict[str, Any]:
        """Validate; returns the ``validation-summary`` fields."""
        started_at = datetime.now(timezone.utc)
        store = self.command["store"]
        reader = package.PackageReader(self.s3, store["bucket"], self.command["infosystemId"])
        revision = self._revision(reader)
        try:
            index_bytes = reader.read(revision, "index.json")
        except Exception as e:
            if _missing(e):
                msg = f"the store has no package revision {revision}"
                raise Precondition(msg) from e
            raise
        index_sha = hashlib.sha256(index_bytes).hexdigest()
        index = json.loads(index_bytes)
        expected = (self.command.get("parameters") or {}).get("indexChecksum")
        torn_down = True
        clone_seconds = 0.0
        t0 = time.monotonic()
        try:
            manifest = self._package_level(reader, revision, index, index_sha, expected)
            if manifest is not None:
                self._restore_and_check(reader, revision, index, manifest, t0)
        finally:
            if any(self.created.values()):
                self._progress("cleanup", 97)
                torn_down = teardown(self.box, self.created)
                if self.clone_started is not None:
                    clone_seconds = time.monotonic() - self.clone_started
        for level in LEVELS:
            self.durations.setdefault(level, 0.0)
        return self._finish(
            reader, revision, index, index_sha, expected, started_at, clone_seconds, torn_down
        )

    def _revision(self, reader: package.PackageReader) -> str:
        wanted = (self.command.get("parameters") or {}).get("revision")
        if wanted:
            return str(wanted)
        revisions = reader.revisions()
        if not revisions:
            msg = "the store holds no package of this infosystem"
            raise Precondition(msg)
        return revisions[-1]

    # --- level 1: package ----------------------------------------------

    def _package_level(
        self,
        reader: package.PackageReader,
        revision: str,
        index: dict[str, Any],
        index_sha: str,
        expected: Optional[str],
    ) -> Optional[dict[str, Any]]:
        """Index, small artifacts and schema; the manifest when all is well."""
        t0 = time.monotonic()
        ok = True
        if expected:
            match = expected.lower() == index_sha
            ok = ok and match
            self._add(Check("package", "index-checksum", PASSED if match else FAILED))
        artifacts = index.get("artifacts") or {}
        small = {p: e for p, e in artifacts.items() if e.get("compression", "none") == "none"}
        bad = []
        for number, (path, entry) in enumerate(sorted(small.items())):
            self.check_abort()
            self._progress(
                "verify",
                2,
                artifact=path,
                step="reading",
                itemsDone=number,
                itemsTotal=len(artifacts),
            )
            try:
                data = reader.read(revision, path)
            except Exception as e:
                if not _missing(e):
                    raise
                data = None
            good = (
                data is not None
                and len(data) == entry.get("sizeBytes")
                and hashlib.sha256(data).hexdigest() == entry.get("sha256")
            )
            self.artifacts.append({"path": path, "verdict": PASSED if good else FAILED})
            if not good:
                bad.append(path)
        manifest = None
        if "manifest.yaml" not in small:
            bad.append("manifest.yaml")
        elif "manifest.yaml" not in bad:
            manifest = yaml.safe_load(reader.read(revision, "manifest.yaml"))
        missing = self._missing_disks(manifest, artifacts) if manifest else []
        bad.extend(missing)
        self.artifacts.extend({"path": p, "verdict": FAILED} for p in missing)
        if bad or not ok:
            # Nothing is restored from a package that does not check out.
            self._add(Check("package", "checksum", FAILED, failedArtifacts=len(bad)))
            self.durations["package"] = time.monotonic() - t0
            self._skip_rest(manifest, from_level=1)
            return None
        self._add(self._schema_check(reader, revision, manifest, small))
        return manifest

    def _schema_check(
        self,
        reader: package.PackageReader,
        revision: str,
        manifest: Any,
        small: dict[str, Any],
    ) -> Check:
        schema_path = "representation-info/drim-schema-v1beta1.json"
        try:
            import jsonschema  # noqa: PLC0415 — optional
        except ImportError:
            return Check("package", "manifest-schema", SKIPPED, reason="no-validator")
        if schema_path not in small:
            return Check("package", "manifest-schema", SKIPPED, reason="no-schema-in-package")
        schema = json.loads(reader.read(revision, schema_path))
        errors = list(jsonschema.Draft202012Validator(schema).iter_errors(manifest))
        return Check(
            "package",
            "manifest-schema",
            FAILED if errors else PASSED,
            errors=len(errors),
        )

    @staticmethod
    def _vms(manifest: dict[str, Any]) -> list[dict[str, Any]]:
        return [
            c for c in (manifest.get("spec") or {}).get("components") or [] if c.get("type") == "vm"
        ]

    def _missing_disks(self, manifest: dict[str, Any], artifacts: dict[str, Any]) -> list[str]:
        missing = []
        for component in self._vms(manifest):
            for index in range(len(component.get("disks") or [])):
                path = f"snapshots/vm/{component['name']}/disk-{index}"
                if path not in artifacts:
                    missing.append(path)
        return missing

    def _skip_rest(self, manifest: Optional[dict[str, Any]], from_level: int) -> None:
        """Every check of the levels after a failed one: not run."""
        for level in LEVELS[from_level:]:
            for check in self._declared(manifest, level):
                self._add(Check(level, check_name(check), SKIPPED, reason="not-run"))

    def _declared(self, manifest: Optional[dict[str, Any]], level: str) -> list[dict[str, Any]]:
        """A level's checks: the package's manifest, the current policy's application checks."""
        if level == "application":
            current = _level_checks(self.command.get("manifest"), level)
            if current:
                return current
        if level == "infrastructure" and manifest is not None:
            declared = _level_checks(manifest, level)
            named = {c.get("target") for c in declared if c.get("type") == "vm-running"}
            # Every VM is booted, declared or not.
            declared += [
                {"type": "vm-running", "target": c["name"]}
                for c in self._vms(manifest)
                if c["name"] not in named
            ]
            return declared
        return _level_checks(manifest, level)

    # --- restore and levels 2-4 ----------------------------------------

    def _restore_and_check(
        self,
        reader: package.PackageReader,
        revision: str,
        index: dict[str, Any],
        manifest: dict[str, Any],
        t0: float,
    ) -> None:
        vms = self._vms(manifest)
        jobs = [
            (component, number)
            for component in vms
            for number in range(len(component.get("disks") or []))
        ]
        volumes: dict[tuple[str, int], str] = {}
        try:
            self._restore_disks(reader, revision, index, jobs, volumes)
        except ChecksumMismatch as e:
            self.artifacts.append({"path": e.path, "verdict": FAILED})
            self._add(Check("package", "checksum", FAILED, failedArtifacts=1))
            self.durations["package"] = time.monotonic() - t0
            self._skip_rest(manifest, from_level=1)
            return
        self._add(Check("package", "checksum", PASSED, artifacts=len(self.artifacts)))
        self.durations["package"] = self._verified_at - t0

        t1 = time.monotonic()
        network = self._network(manifest, vms)
        self._boot(manifest, vms, volumes, network)
        self.durations["infrastructure"] = time.monotonic() - t1

        self._probe_levels(manifest, vms, network)

    def _restore_disks(
        self,
        reader: package.PackageReader,
        revision: str,
        index: dict[str, Any],
        jobs: list[tuple[dict[str, Any], int]],
        volumes: dict[tuple[str, int], str],
    ) -> None:
        """Every disk to an image, checked on the way; then, once all of them
        check out, a volume from each. A few at a time, both passes."""
        self._done = 0
        self._total = len(jobs) or 1
        self._reading: dict[str, float] = {}
        self._verified_at = time.monotonic()
        images: dict[tuple[str, int], str] = {}
        self._parallel(jobs, lambda job: self._restore_one(reader, revision, index, job, images))
        self._verified_at = time.monotonic()
        self._parallel(jobs, lambda job: self._volume_one(index, job, images, volumes))

    def _parallel(self, jobs: list[tuple[dict[str, Any], int]], work: Callable[..., None]) -> None:
        """``work`` on each job, ``parallel_restores`` at a time; the first
        failure stops the rest at their next chunk."""
        self._stop.clear()
        workers = max(1, min(self.parallel_restores, len(jobs) or 1))
        errors: list[BaseException] = []
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="drim-restore") as pool:
            futures = [pool.submit(work, job) for job in jobs]
            for future in as_completed(futures):
                error = future.exception()
                if error is not None and not isinstance(error, _Stopped):
                    errors.append(error)
                    self._stop.set()
        if errors:
            for kind in (Aborted, ChecksumMismatch):
                matching = [e for e in errors if isinstance(e, kind)]
                if matching:
                    raise matching[0]
            raise errors[0]

    def _restore_one(
        self,
        reader: package.PackageReader,
        revision: str,
        index: dict[str, Any],
        job: tuple[dict[str, Any], int],
        images: dict[tuple[str, int], str],
    ) -> None:
        component, number = job
        if self._stop.is_set():
            raise _Stopped
        self.check_abort()
        path = f"snapshots/vm/{component['name']}/disk-{number}"
        entry = index["artifacts"][path]
        raw_total = int(entry.get("uncompressedSizeBytes") or entry.get("sizeBytes") or 0)

        def report(step: str, done: int) -> None:
            self._report_disk(component["name"], path, step, done, raw_total)

        report("preparing", 0)
        image_id = self._made("images", self.box.create_image(self._name(component["name"], str(number))))
        state = {"raw": 0, "reported": time.monotonic()}

        def on_chunk(raw_bytes: int) -> None:
            state["raw"] = raw_bytes
            if self._stop.is_set():
                raise _Stopped
            if time.monotonic() - state["reported"] >= PROGRESS_SECONDS:
                state["reported"] = time.monotonic()
                self.check_abort()
                report("reading", raw_bytes)

        report("reading", 0)
        # Whatever stops the stream (a mismatch, an abort) reaches the upload
        # as an error inside the HTTP client; the original is kept here.
        failure: list[BaseException] = []

        def stream() -> Iterator[bytes]:
            try:
                yield from verified(reader.chunks(revision, path), path, entry, on_chunk)
            except GeneratorExit:
                raise
            except BaseException as e:
                failure.append(e)
                raise

        try:
            stored = self.box.upload_image(image_id, stream())
        except Exception:
            if failure:
                raise failure[0] from None
            raise
        if failure:
            raise failure[0]
        with self._lock:
            self.artifacts.append({"path": path, "verdict": PASSED})
        if raw_total and stored and stored != raw_total:
            # Landed short: a raw import has no integrity check of its own (§8.1).
            raise ChecksumMismatch(path)
        with self._lock:
            images[job[0]["name"], number] = image_id
            self._reading[path] = 1.0

    def _report_disk(self, component: str, path: str, step: str, done: int, total: int) -> None:
        with self._lock:
            if step == "reading":
                self._reading[path] = min(1.0, done / total) if total else 0.0
            if step == "stored":
                self._done += 1
            done_items = self._done
            # Streaming into Glance is most of the work; volumes the rest.
            share = (40 * sum(self._reading.values()) + 10 * done_items) / self._total
        self._progress(
            "restore",
            5 + int(share),
            component=component,
            artifact=path,
            step=step,
            bytesDone=done,
            bytesTotal=total,
            itemsDone=done_items,
            itemsTotal=self._total,
        )

    def _volume_one(
        self,
        index: dict[str, Any],
        job: tuple[dict[str, Any], int],
        images: dict[tuple[str, int], str],
        volumes: dict[tuple[str, int], str],
    ) -> None:
        component, number = job
        if self._stop.is_set():
            raise _Stopped
        self.check_abort()
        path = f"snapshots/vm/{component['name']}/disk-{number}"
        entry = index["artifacts"][path]
        raw_total = int(entry.get("uncompressedSizeBytes") or entry.get("sizeBytes") or 0)
        disk = component["disks"][number]
        size_gib = max(int(disk.get("sizeGiB") or 0), math.ceil(raw_total / GIB), 1)
        volume_id = self._made(
            "volumes",
            self.box.create_volume(
                self._name(component["name"], str(number)), images[component["name"], number], size_gib
            ),
        )
        with self._lock:
            volumes[(component["name"], number)] = volume_id
        self._report_disk(component["name"], path, "stored", raw_total, raw_total)

    # --- networks and security groups ----------------------------------

    def _network(self, manifest: dict[str, Any], vms: list[dict[str, Any]]) -> dict[str, Any]:  # noqa: C901, PLR0912
        """Isolated networks, the recreated groups, and a port per interface."""
        self.check_abort()
        self._progress("restore", 56)
        settings = self.settings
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

        # Addresses: the captured CIDR, or one carved from network_cidr.
        base = ipaddress.ip_network(settings.network_cidr, strict=False)
        cidrs: dict[str, str] = {}
        cidr_map: dict[str, str] = {}
        for number, name in enumerate(names):
            source = (declared.get(name) or {}).get("cidr")
            if source and settings.addressing == "source":
                cidrs[name] = source
            else:
                start = int(base.network_address) + number * base.num_addresses
                cidrs[name] = str(ipaddress.ip_network((start, base.prefixlen)))
            if source:
                cidr_map[source] = cidrs[name]
        wanted: dict[str, set[str]] = {name: set() for name in names}
        if settings.addressing == "source":
            for rows in interfaces.values():
                for row in rows:
                    for address in row.get("addresses") or []:
                        if address.get("ip"):
                            wanted[row["network"]].add(address["ip"])

        networks: dict[str, tuple[str, str]] = {}
        for name in names:
            network_id, subnet_id = self.box.create_network(
                self._name("net", name),
                cidrs[name],
                allocation_pools(cidrs[name], wanted[name]),
            )
            self._made("networks", network_id)
            networks[name] = (network_id, subnet_id)

        group_ids = {
            name: self._made("groups", self.box.create_security_group(self._name("sg", name)))
            for name in sorted(groups)
        }
        for name in sorted(groups):
            self.group_fidelity.append(self._rules(group_ids[name], name, groups[name], group_ids, cidr_map))
        # The control probe: in a group every restored port admits, so it can
        # tell a target that listens from one that is filtered (§8.2a).
        control = self._made("groups", self.box.create_security_group(self._name("sg", "control")))
        for ethertype in ("IPv4", "IPv6"):
            self.box.add_rule(control, direction="egress", ethertype=ethertype)
        admit = self._made("groups", self.box.create_security_group(self._name("sg", "admit-control")))
        self.box.add_rule(admit, direction="ingress", ethertype="IPv4", remote_group_id=control)

        ports: dict[str, list[str]] = {}
        addresses: dict[str, dict[str, str]] = {}
        preserved: dict[str, bool] = {}
        for component in vms:
            name = component["name"]
            ports[name], addresses[name], preserved[name] = [], {}, True
            for number, row in enumerate(interfaces[name]):
                network_id, subnet_id = networks[row["network"]]
                captured = next(
                    (a["ip"] for a in row.get("addresses") or [] if a.get("ip")), None
                )
                security = row.get("portSecurity", True)
                port_id, ip = self.box.create_port(
                    self._name(name, str(number)),
                    network_id,
                    subnet_id,
                    captured if settings.addressing == "source" else None,
                    [group_ids[g] for g in row.get("securityGroups") or [] if g in group_ids]
                    + [admit],
                    port_security=security,
                )
                self._made("ports", port_id)
                ports[name].append(port_id)
                addresses[name].setdefault(row["network"], ip)
                preserved[name] = preserved[name] and bool(captured) and ip == captured
        return {
            "networks": networks,
            "interfaces": interfaces,
            "groups": group_ids,
            "control": control,
            "ports": ports,
            "addresses": addresses,
            "preserved": preserved,
        }

    def _rules(
        self,
        group_id: str,
        name: str,
        rules: list[dict[str, Any]],
        group_ids: dict[str, str],
        cidr_map: dict[str, str],
    ) -> dict[str, Any]:
        """Recreate a group's rules; how faithfully, per §6.8a(1)."""
        counts: dict[str, Any] = {"name": name, "faithful": 0, "degraded": 0, "dropped": 0}
        for rule in rules:
            args: dict[str, Any] = {
                "direction": rule.get("direction") or "ingress",
                "ethertype": rule.get("ethertype") or "IPv4",
            }
            protocol = rule.get("protocol") or "any"
            if protocol != "any":
                args["protocol"] = protocol
            ports = str(rule.get("ports") or "")
            if ports:
                low, _, high = ports.partition("-")
                args["port_range_min"] = int(low)
                args["port_range_max"] = int(high or low)
            fidelity = "faithful"
            if rule.get("remoteRef"):
                args["remote_group_id"] = group_ids[rule["remoteRef"]]
            elif rule.get("remote"):
                remote = rule["remote"]
                if remote in cidr_map:
                    args["remote_ip_prefix"] = cidr_map[remote]
                else:
                    args["remote_ip_prefix"] = remote
                    if remote not in ("0.0.0.0/0", "::/0"):
                        fidelity = "degraded"  # an unmapped literal range
            try:
                self.box.add_rule(group_id, **args)
            except Exception as e:
                logger.info("Group %s: a rule was dropped (%s)", name, type(e).__name__)
                fidelity = "dropped"
            counts[fidelity] += 1
        return counts

    # --- level 2: infrastructure ---------------------------------------

    def _flavor(self, component: dict[str, Any]) -> str:
        override = (self.settings.flavor_overrides or {}).get(component["name"])
        if override:
            return self.box.flavor_id(override)
        requirements = component.get("requirements") or {}
        cpu = int(requirements.get("cpu") or 1)
        ram_mib = int(math.ceil(float(requirements.get("memoryGiB") or 0.5) * 1024))
        return self.box.smallest_flavor(cpu, ram_mib)

    def _boot(
        self,
        manifest: dict[str, Any],
        vms: list[dict[str, Any]],
        volumes: dict[tuple[str, int], str],
        network: dict[str, Any],
    ) -> set[str]:
        """Boot the VMs level by level; returns the names that booted."""
        declared = self._declared(manifest, "infrastructure")
        for check in declared:
            if check.get("type") != "vm-running":
                # guest-agent and the like need access inside the guest.
                self._add(Check("infrastructure", check_name(check), SKIPPED, reason="no-guest-access"))
        order = sorted({int((c.get("restore") or {}).get("bootOrder") or 0) for c in vms})
        booted: set[str] = set()
        total = len(vms) or 1
        for level in order:
            self.check_abort()
            batch = [c for c in vms if int((c.get("restore") or {}).get("bootOrder") or 0) == level]
            servers = {}
            for component in batch:
                name = component["name"]
                disks = [volumes[(name, n)] for n in range(len(component.get("disks") or []))]
                server_id = self.box.create_server(
                    self._name(name),
                    self._flavor(component),
                    network["ports"][name],
                    volumes=disks,
                )
                servers[name] = self._made("servers", server_id)
            results = self._wait_booted(servers)
            for component in batch:
                name = component["name"]
                verdict, reason = results[name]
                if verdict == PASSED:
                    booted.add(name)
                mode = None
                if any(n.get("addresses") for n in component.get("networks") or []):
                    mode = "preserve" if network["preserved"].get(name) else "dhcp"
                self._add(
                    Check(
                        "infrastructure",
                        f"vm-running {name}",
                        verdict,
                        mode,
                        **({"reason": reason} if reason else {}),
                    )
                )
                self._progress(
                    "restore",
                    60 + int(15 * len([c for c in self.checks if c.level == "infrastructure"]) / total),
                    component=name,
                    itemsDone=len([c for c in self.checks if c.level == "infrastructure"]),
                    itemsTotal=total,
                )
        return booted

    def _wait_booted(self, servers: dict[str, str]) -> dict[str, tuple[str, Optional[str]]]:
        """Each server to ACTIVE and a booted console, or why not."""
        timeout = self.settings.boot_timeout
        started = time.monotonic()
        active_at: dict[str, float] = {}
        results: dict[str, tuple[str, Optional[str]]] = {}
        while len(results) < len(servers):
            self.check_abort()
            now = time.monotonic()
            for name, server_id in servers.items():
                if name in results:
                    continue
                if name not in active_at:
                    status = self.box.server_status(server_id)
                    if status == "ERROR":
                        results[name] = (FAILED, "server-error")
                        continue
                    if status != "ACTIVE":
                        if now - started > timeout:
                            results[name] = (FAILED, "not-active")
                        continue
                    active_at[name] = now
                text = self.box.console(server_id)
                state = boot_state(text)
                if state == "booted":
                    results[name] = (PASSED, None)
                elif state == "failed":
                    results[name] = (FAILED, "boot-failed")
                elif not text.strip() and now - active_at[name] > min(timeout, SILENT_CONSOLE_SECONDS):
                    results[name] = (INCONCLUSIVE, "no-console-output")
                elif now - started > timeout:
                    results[name] = (FAILED, "boot-timeout")
            if len(results) < len(servers):
                self.sleep(POLL_SECONDS)
        return results

    # --- levels 3 and 4: probes ----------------------------------------

    def _probe_levels(  # noqa: C901, PLR0912, PLR0915
        self,
        manifest: dict[str, Any],
        vms: list[dict[str, Any]],
        network: dict[str, Any],
    ) -> None:
        names = {c["name"] for c in vms}
        addresses = network["addresses"]
        interfaces = network["interfaces"]
        # Per probe ("dr-service" or a component name) the checks it runs.
        plans: dict[str, list[dict[str, Any]]] = {}
        # Per manifest check: (level, check, probe, plan index) or a verdict now.
        pending: list[tuple[str, dict[str, Any], str, int]] = []
        listeners: dict[tuple[str, int], tuple[str, int]] = {}

        # The levels each probe serves, for timing the levels.
        served: dict[str, set[str]] = {}

        def plan(probe: str, row: dict[str, Any], level: str) -> int:
            served.setdefault(probe, set()).add(level)
            rows = plans.setdefault(probe, [])
            row["i"] = len(rows)
            rows.append(row)
            return row["i"]

        for level in ("connectivity", "application"):
            for check in self._declared(manifest, level):
                kind = check.get("type")
                name = check_name(check)
                if kind not in ("tcp", "http"):
                    self._add(Check(level, name, SKIPPED, reason="no-guest-access"))
                    continue
                target, port, path = parse_target(str(check.get("target") or ""), kind)
                if target not in names or port is None:
                    self._add(Check(level, name, SKIPPED, reason="target-not-restored"))
                    continue
                source = check.get("from") or CONTROL
                if source not in names:
                    source = CONTROL
                if source == CONTROL:
                    shared = list(addresses[target])
                else:
                    mine = {row["network"] for row in interfaces[source]}
                    shared = [n for n in addresses[target] if n in mine]
                if not shared:
                    # Only a router joined them at the source; there is none here.
                    self._add(Check(level, name, SKIPPED, reason="no-shared-network"))
                    continue
                host = addresses[target][shared[0]]
                expect = check.get("expect") or "reachable"
                timeout = int(check.get("timeoutSeconds") or DEFAULT_CHECK_TIMEOUT)
                row = {
                    "kind": kind,
                    "host": host,
                    "port": port,
                    "expect": expect,
                    "timeout": min(timeout, NEGATIVE_WINDOW) if expect == "blocked" else timeout,
                }
                if kind == "http":
                    row["path"] = path
                    row["expectStatus"] = int(check.get("expectStatus") or 200)
                pending.append((level, check, source, plan(source, row, level)))
                if expect == "blocked" and (target, port) not in listeners:
                    listeners[(target, port)] = (
                        CONTROL,
                        plan(
                            CONTROL,
                            {
                                "kind": "tcp",
                                "host": host,
                                "port": port,
                                "expect": "reachable",
                                "timeout": DEFAULT_CHECK_TIMEOUT,
                            },
                            "connectivity",
                        ),
                    )
        if not plans:
            return

        # The control probe first when a negative check needs its answer, so
        # the listener is known to be up before a flow to it is called denied.
        sources = sorted(p for p in plans if p != CONTROL)
        phases = [[CONTROL], sources] if listeners and CONTROL in plans else [sorted(plans)]
        outcomes: dict[str, dict[int, dict[str, Any]]] = {}
        for phase in phases:
            phase = [p for p in phase if p in plans]
            if not phase:
                continue
            t0 = time.monotonic()
            outcomes.update(self._run_probes(phase, plans, network))
            # Probes serve both levels at once: each level is charged the
            # phases it took part in.
            for level in set().union(*(served[p] for p in phase)):
                self.durations[level] = self.durations.get(level, 0.0) + time.monotonic() - t0

        def outcome(probe: str, index: int) -> Optional[dict[str, Any]]:
            return (outcomes.get(probe) or {}).get(index)

        def opened(result: Optional[dict[str, Any]]) -> bool:
            return bool(result) and result.get("outcome") == "open"  # type: ignore[union-attr]

        established: set[tuple[str, int]] = {
            key for key, (probe, index) in listeners.items() if opened(outcome(probe, index))
        }
        for level, check, probe, index in pending:
            target, port, _ = parse_target(str(check.get("target") or ""), check["type"])
            row = plans[probe][index]
            result = outcome(probe, index)
            if row["expect"] == "reachable" and opened(result):
                if check["type"] != "http" or result.get("status") == row.get("expectStatus"):  # type: ignore[union-attr]
                    established.add((target, port))  # type: ignore[arg-type]
        for level, check, probe, index in pending:
            target, port, _ = parse_target(str(check.get("target") or ""), check["type"])
            row = plans[probe][index]
            result = outcome(probe, index)
            name = check_name(check)
            if result is None:
                self._add(Check(level, name, INCONCLUSIVE, reason="probe-silent"))
            elif row["expect"] == "blocked":
                if opened(result):
                    verdict, why = FAILED, "connected"
                elif (target, port) in established:
                    verdict, why = PASSED, "listener-established"
                else:
                    # Closed and denied look alike from outside (§8.2a).
                    verdict, why = INCONCLUSIVE, "listener-not-established"
                self._add(Check(level, name, verdict, outcome=result.get("outcome"), reason=why))
            elif check["type"] == "http":
                good = opened(result) and result.get("status") == row["expectStatus"]
                self._add(
                    Check(level, name, PASSED if good else FAILED, outcome=result.get("outcome"), status=result.get("status"))
                )
            else:
                self._add(Check(level, name, PASSED if opened(result) else FAILED, outcome=result.get("outcome")))

    def _run_probes(
        self, probes: list[str], plans: dict[str, list[dict[str, Any]]], network: dict[str, Any]
    ) -> dict[str, dict[int, dict[str, Any]]]:
        """Boot one probe VM per entry, wait for its results, delete it."""
        settings = self.settings
        flavor = self.box.flavor_id(settings.probe_flavor)
        image = self.box.image_id(settings.probe_image)
        servers: dict[str, str] = {}
        probe_ports: dict[str, list[str]] = {}
        for probe in probes:
            self.check_abort()
            ports = []
            if probe == CONTROL:
                rows = [
                    {"network": name, "securityGroups": [], "portSecurity": True}
                    for name in sorted(network["networks"])
                ]
            else:
                rows = network["interfaces"][probe]
            for number, row in enumerate(rows):
                network_id, subnet_id = network["networks"][row["network"]]
                groups = (
                    [network["control"]]
                    if probe == CONTROL
                    else [network["groups"][g] for g in row.get("securityGroups") or [] if g in network["groups"]]
                )
                port_id, _ = self.box.create_port(
                    self._name("probe", probe, str(number)),
                    network_id,
                    subnet_id,
                    None,
                    groups,
                    port_security=row.get("portSecurity", True),
                )
                ports.append(self._made("ports", port_id))
            probe_ports[probe] = ports
            servers[probe] = self._made(
                "servers",
                self.box.create_server(
                    self._name("probe", probe),
                    flavor,
                    ports,
                    image_id=image,
                    user_data=probe_user_data(plans[probe]),
                ),
            )
        longest = max(max((r["timeout"] for r in plans[p]), default=0) for p in probes)
        deadline = time.monotonic() + settings.boot_timeout + longest + 60
        results: dict[str, dict[int, dict[str, Any]]] = {}
        finished: set[str] = set()
        while len(finished) < len(servers):
            self.check_abort()
            for probe, server_id in servers.items():
                if probe in finished:
                    continue
                if self.box.server_status(server_id) == "ERROR":
                    finished.add(probe)
                    continue
                found, done = read_probe(self.box.console(server_id))
                results[probe] = found
                if done:
                    finished.add(probe)
            self._progress(
                "verify",
                76 + int(18 * len(finished) / (len(servers) or 1)),
                itemsDone=len(finished),
                itemsTotal=len(servers),
            )
            if len(finished) < len(servers):
                if time.monotonic() > deadline:
                    break
                self.sleep(POLL_SECONDS)
        # Probes go as soon as they have answered; teardown catches the rest.
        for probe, server_id in servers.items():
            try:
                self.box.delete("servers", server_id)
                self.created["servers"].remove(server_id)
                for port_id in probe_ports[probe]:
                    self.box.delete("ports", port_id)
                    self.created["ports"].remove(port_id)
            except Exception:
                logger.exception("Could not delete probe %s", probe)
        return results

    # --- the report ----------------------------------------------------

    def _finish(
        self,
        reader: package.PackageReader,
        revision: str,
        index: dict[str, Any],
        index_sha: str,
        expected: Optional[str],
        started_at: datetime,
        clone_seconds: float,
        torn_down: bool,
    ) -> dict[str, Any]:
        levels: list[dict[str, Any]] = []
        for level in LEVELS:
            checks = [c for c in self.checks if c.level == level]
            levels.append(
                {
                    "level": level,
                    "verdict": aggregate([c.verdict for c in checks]),
                    "durationSeconds": round(self.durations.get(level, 0.0), 1),
                    "checks": checks,
                }
            )
        ran = [lv["verdict"] for lv in levels if lv["verdict"] != SKIPPED]
        verdict = aggregate(ran) if ran else INCONCLUSIVE
        executed = len([c for c in self.checks if c.verdict != SKIPPED])
        path = f"validations/{self.operation}/report.json"
        report = {
            "kind": "DRIMValidationReport",
            "reportVersion": "1",
            "operation": self.operation,
            "infosystemId": self.command["infosystemId"],
            "revision": revision,
            "package": {
                "indexSha256": index_sha,
                **({"indexSha256Expected": expected} if expected else {}),
                "packageFormatVersion": index.get("packageFormatVersion"),
            },
            "verdict": verdict,
            "executed": executed,
            "startedAt": started_at.isoformat(),
            "finishedAt": datetime.now(timezone.utc).isoformat(),
            "cloneSeconds": round(clone_seconds, 1),
            "tornDown": torn_down,
            "isolation": "strict",
            "levels": [
                {**{k: v for k, v in lv.items() if k != "checks"}, "checks": [c.report() for c in lv["checks"]]}
                for lv in levels
            ],
            "artifacts": sorted(self.artifacts, key=lambda a: a["path"]),
            "securityGroups": self.group_fidelity,
            "producer": {"name": "waldur-site-agent DRIM service", "version": self.producer_version},
            "signature": {"algorithm": ALGORITHM, "publicKeyFingerprint": self.signer.fingerprint()},
        }
        data = json.dumps(report, indent=2, sort_keys=False).encode()
        reader.put(revision, path, data, "application/json")
        reader.put(revision, path + ".sig", self.signer.sign(data), "application/octet-stream")
        reader.put(revision, path + ".pub", self.signer.public_pem(), "application/x-pem-file")
        return {
            "revision": revision,
            "verdict": verdict,
            "executed": executed,
            "checks": [c.summary() for c in self.checks],
            "levels": [
                {"level": lv["level"], "verdict": lv["verdict"], "durationSeconds": lv["durationSeconds"]}
                for lv in levels
            ],
            "cloneSeconds": round(clone_seconds, 1),
            "tornDown": torn_down,
            "report": {
                "path": path,
                "sha256": hashlib.sha256(data).hexdigest(),
                "signatureAlgorithm": ALGORITHM,
                "publicKeyFingerprint": self.signer.fingerprint(),
            },
        }


def _level_checks(manifest: Optional[dict[str, Any]], level: str) -> list[dict[str, Any]]:
    for row in (((manifest or {}).get("spec") or {}).get("validation") or {}).get("levels") or []:
        if row.get("name") == level:
            return [dict(c) for c in row.get("checks") or []]
    return []


def _missing(error: Exception) -> bool:
    response = getattr(error, "response", None) or {}
    code = str((response.get("Error") or {}).get("Code") or "")
    return code in ("NoSuchKey", "404", "NotFound")


def verified(
    chunks: Iterator[bytes],
    path: str,
    entry: dict[str, Any],
    on_chunk: Optional[Callable[[int], None]] = None,
) -> Iterator[bytes]:
    """An artifact's raw bytes, checked against its index entry on the way.

    The compressed bytes are hashed as read and the raw ones as inflated; a
    mismatch raises ``ChecksumMismatch`` after the last byte, before the
    consumer sees the end of the stream.
    """
    gzip = entry.get("compression") == "gzip"
    sent, raw = hashlib.sha256(), hashlib.sha256()
    sent_size = raw_size = 0
    inflater = zlib.decompressobj(31) if gzip else None
    for chunk in chunks:
        sent.update(chunk)
        sent_size += len(chunk)
        if inflater is None:
            raw_size += len(chunk)
            if on_chunk:
                on_chunk(raw_size)
            yield chunk
            continue
        data = chunk
        while data:
            try:
                out = inflater.decompress(data, INFLATE_BYTES)
            except zlib.error as e:
                raise ChecksumMismatch(path) from e
            data = inflater.unconsumed_tail
            if out:
                raw.update(out)
                raw_size += len(out)
                if on_chunk:
                    on_chunk(raw_size)
                yield out
            if inflater.eof:
                if inflater.unused_data or data:
                    raise ChecksumMismatch(path)
                break
    if inflater is not None:
        tail = inflater.flush()
        if tail:
            raw.update(tail)
            raw_size += len(tail)
            yield tail
        if not inflater.eof:
            raise ChecksumMismatch(path)
    good = sent_size == entry.get("sizeBytes") and sent.hexdigest() == entry.get("sha256")
    if gzip:
        good = (
            good
            and raw.hexdigest() == entry.get("uncompressedSha256")
            and raw_size == entry.get("uncompressedSizeBytes", raw_size)
        )
    if not good:
        raise ChecksumMismatch(path)
