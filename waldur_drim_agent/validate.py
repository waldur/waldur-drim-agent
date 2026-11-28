"""A validation: a package revision restored into a new tenant and checked (§8).

The run makes a project of its own, restores the infosystem there on
networks with no router (``isolation: strict``), checks it, and deletes the
project with everything in it on every exit path (§8.3). Every resource
carries the operation, so ``cleanup`` finds what a dead run left.

The four levels run in order, each timed, and each made of checks that can
fail:

1. **package** — ``index.json`` (against the checksum Waldur expects, when it
   names one), every small artifact's size and SHA-256, the manifest against
   the DRIM schema, and each disk's compressed and raw SHA-256 *while it
   streams into Glance*: read once, checked before anything is restored from
   it (§8.1). Volumes are made only once every disk checked out.
2. **infrastructure** — per VM: ACTIVE and booted (a console marker, or SSH
   with the run's key), the run's key accepted (cloud-init adds it for the new
   instance; a guest that does not is ``inconclusive``), configured systemd
   units active, every disk present at its size (``lsblk``), and the ports
   the checks name listening.
3. **connectivity** — each tcp check run *from its source VM* over SSH, so
   the recreated security groups apply as they would; a negative check passes
   only when its target is known to listen, otherwise ``inconclusive``
   (§8.2a). And isolation: no restored VM reaches the source's floating
   addresses, its gateways or the outside.
4. **application** — the policy's http, tcp and script checks, from the VM
   they name (or the probe).

The in-guest checks run from one probe VM that holds the run's private key in
its user-data and reports ``DRIM-CHECK`` lines on its serial console; the
key dies with the project. Events carry verdicts only.

The command's ``validate`` gates (§9.6) stop the run as they stop a recovery
(see ``gates``): ``before-transfer`` once the package's small artifacts
checked out and before anything is made, ``after-restore`` once the volumes
are made, ``before-level`` and ``before-applications`` while the servers
boot, ``before-checks`` once everything is up and before the in-guest
checks, and ``before-teardown`` before the clone is deleted. The clone is
deleted on every way out, a timed-out or aborted gate included.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import logging
import math
import re
import shlex
import threading
import time
import zlib
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

import yaml

from waldur_drim_agent import failures, package, sandbox
from waldur_drim_agent.backup import Aborted, Precondition
from waldur_drim_agent.failures import ValidationFailed
from waldur_drim_agent.gates import BootPlan, Ended, GateWaiter, operation_gates, plan_boot
from waldur_drim_agent.signing import ALGORITHM, Signer

logger = logging.getLogger(__name__)

PASSED, FAILED, INCONCLUSIVE, SKIPPED = "passed", "failed", "inconclusive", "skipped"
LEVELS = ("package", "infrastructure", "connectivity", "application")
CONTROL = "dr-service"
GIB = 1024**3
# Decompressed bytes handed on at a time: a run of zeros compresses about a
# thousandfold, so a 4 MiB read must not be inflated in one go.
INFLATE_BYTES = 8 * 1024 * 1024
PROGRESS_SECONDS = 10
# Whole-disk attempts when an upload to Glance breaks off in transit.
UPLOAD_ATTEMPTS = 3
UPLOAD_RETRY_SECONDS = 10
POLL_SECONDS = 5
# A guest that has written nothing to its console by then is not going to.
SILENT_CONSOLE_SECONDS = 180
DEFAULT_CHECK_TIMEOUT = 120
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
        return done.returncode, done.stdout.decode(errors="replace"), done.stderr.decode(errors="replace")
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"

def parallel(work, rows, per_host=4):
    # sshd drops connections beyond MaxStartups: a few per guest at a time.
    gates, threads = {}, []
    for row in rows:
        gate = gates.setdefault(row.get("host"), threading.Semaphore(per_host))
        def job(row=row, gate=gate):
            with gate:
                work(row)
        threads.append(threading.Thread(target=job))
    for t in threads:
        t.start()
    for t in threads:
        t.join()

def main():
    with open("/run/drim/plan.json") as source:
        plan = json.load(source)
    say("PROBE")
    users = {}
    deadline = time.time() + plan["accessSeconds"]

    def reach(row):
        reason = "connect"
        while True:
            for user in plan["users"]:
                rc, out, err = run(SSH + [user + "@" + row["host"], "true"], 40)
                if rc == 0:
                    users[row["host"]] = user
                    say("CHECK", i=row["i"], rc=0, out="ok")
                    return
                if "denied" in err or "authentication" in err:
                    reason = "auth"
            if time.time() >= deadline:
                say("CHECK", i=row["i"], rc=1, out=reason)
                return
            time.sleep(10)

    started = time.time()
    parallel(reach, plan["access"], per_host=1)
    say("PHASE", name="access", seconds=round(time.time() - started, 1))

    def task(row):
        host = row.get("host")
        script = row["script"].encode()
        if host is None:
            rc, out, err = run(["bash", "-s"], row["timeout"], script)
        elif users.get(host):
            rc, out, err = run(SSH + [users[host] + "@" + host, "bash -s"], row["timeout"], script)
        else:
            say("CHECK", i=row["i"], skipped="no-access")
            return
        say("CHECK", i=row["i"], rc=rc, out=out.strip()[-1500:])

    for number, phase in enumerate(plan["phases"]):
        started = time.time()
        parallel(task, phase)
        say("PHASE", name="phase-%d" % number, seconds=round(time.time() - started, 1))
    say("DONE")

main()
"""


class ChecksumMismatch(ValidationFailed):
    """An artifact's bytes are not what the index says."""

    def __init__(self, path: str) -> None:
        """Name the artifact."""
        super().__init__(path, "artifact-mismatch", artifact=path)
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


def read_probe(text: str) -> tuple[dict[int, dict[str, Any]], dict[str, float], bool]:
    """The probe's results so far, its phase times, and whether it finished."""
    results: dict[int, dict[str, Any]] = {}
    phases: dict[str, float] = {}
    done = False
    for line in (text or "").splitlines():
        start = line.find("DRIM-")
        if start < 0:
            continue
        kind, _, payload = line[start + 5 :].partition(" ")
        if kind == "DONE":
            done = True
            continue
        if kind not in ("CHECK", "PHASE"):
            continue
        try:
            fields = json.loads(payload)
        except ValueError:
            continue
        if not isinstance(fields, dict):
            continue
        if kind == "CHECK" and isinstance(fields.get("i"), int):
            results[fields["i"]] = fields
        elif kind == "PHASE" and isinstance(fields.get("seconds"), (int, float)):
            phases[str(fields.get("name"))] = float(fields["seconds"])
    return results, phases, done


def boot_state(text: str) -> Optional[str]:
    """``booted``, ``failed`` or None (still booting, or nothing to tell)."""
    for pattern in BOOT_FAILED:
        if pattern.search(text):
            return "failed"
    for pattern in BOOTED:
        if pattern.search(text):
            return "booted"
    return None


def probe_user_data(private_key: str, plan: dict[str, Any], script: str = PROBE_SCRIPT) -> str:
    """The cloud-config of the probe VM: the run's key, the plan, the script."""

    def entry(path: str, mode: str, data: str) -> list[str]:
        return [
            f"  - path: {path}",
            f"    permissions: '{mode}'",
            "    encoding: b64",
            f"    content: {base64.b64encode(data.encode()).decode()}",
        ]

    return "\n".join(
        [
            "#cloud-config",
            "write_files:",
            *entry("/run/drim/key", "0600", private_key),
            *entry("/run/drim/plan.json", "0600", json.dumps(plan, separators=(",", ":"))),
            *entry("/run/drim/probe.py", "0700", script),
            "runcmd:",
            "  - [python3, /run/drim/probe.py]",
            "",
        ]
    )


def ssh_keypair() -> tuple[str, str]:
    """A throwaway Ed25519 keypair: OpenSSH private key and public line."""
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: PLC0415
        Ed25519PrivateKey,
    )

    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    ).decode()
    public = (
        key.public_key()
        .public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        .decode()
    )
    return private, public + " drim-validation"


def _literal(host: str) -> str:
    """``host`` if it is a plain IP literal (no scope id), else ValueError."""
    address = _address(host)
    if address is None:
        msg = f"not an IP address: {host!r}"
        raise ValueError(msg)
    return address


def _port(port: Any) -> int:
    value = int(port)
    if not 0 < value < 65536:  # noqa: PLR2004
        msg = f"not a port: {port!r}"
        raise ValueError(msg)
    return value


def tcp_script(host: str, port: int, attempts: int) -> str:
    """Prints open, refused, timeout or unreachable for one tcp connect.

    The address and port are checked and passed to the inner shell as
    arguments, never spliced into its command string.
    """
    return (
        f"h={shlex.quote(_literal(host))}; p={_port(port)}\n"
        "r=unreachable\n"
        f"for n in $(seq {int(attempts)}); do\n"
        """  o=$(timeout 5 bash -c 'exec 3<>"/dev/tcp/$0/$1"' "$h" "$p" 2>&1); c=$?\n"""
        "  if [ $c -eq 0 ]; then echo open; exit 0; fi\n"
        '  case "$o" in *refused*) r=refused;; *) [ $c -eq 124 ] && [ $r != refused ] && r=timeout;; esac\n'
        "  sleep 2\n"
        "done\n"
        "echo $r\n"
    )


def http_url(host: str, port: int, path: str) -> str:
    """``http://host:port/path``, every part checked."""
    if not SAFE_PATH.match(path):
        msg = f"not a safe path: {path!r}"
        raise ValueError(msg)
    address = _literal(host)
    if ":" in address:
        address = f"[{address}]"
    return f"http://{address}:{_port(port)}{path}"


def http_script(host: str, port: int, path: str, status: int, attempts: int) -> str:
    """Prints the HTTP status (000 for none) and curl's exit code."""
    return (
        f"u={shlex.quote(http_url(host, port, path))}\n"
        f"for n in $(seq {int(attempts)}); do\n"
        """  s=$(curl -s -o /dev/null -m 10 -w '%{http_code}' "$u"); c=$?\n"""
        f'  [ "$s" = "{int(status)}" ] && break\n'
        "  sleep 3\n"
        "done\n"
        'echo "$s $c"\n'
    )


def isolation_script(addresses: list[str], endpoints: list[str]) -> str:
    """Prints ``leaks=N``: how many of these answered at all."""
    pings = " ".join(shlex.quote(_literal(a)) for a in addresses)
    checked = []
    for endpoint in endpoints:
        valid = _endpoint(endpoint)
        if valid is None:
            msg = f"not an endpoint: {endpoint!r}"
            raise ValueError(msg)
        checked.append(shlex.quote(valid))
    tcps = " ".join(checked)
    return (
        "leaks=0\n"
        f'for a in {pings}; do ping -c1 -W2 "$a" >/dev/null 2>&1 && leaks=$((leaks+1)); done\n'
        f"for e in {tcps}; do\n"
        """  o=$(timeout 5 bash -c 'exec 3<>"/dev/tcp/$0/$1"' "${e%:*}" "${e##*:}" 2>&1); c=$?\n"""
        '  if [ $c -eq 0 ]; then leaks=$((leaks+1)); else case "$o" in *refused*) leaks=$((leaks+1));; esac; fi\n'
        "done\n"
        "echo leaks=$leaks\n"
    )


def listening_ports(text: str) -> set[int]:
    """Ports in ``ss -ltnH`` or ``netstat -ltn`` output."""
    ports = set()
    for line in text.splitlines():
        tokens = line.split()
        if len(tokens) > 3 and ":" in tokens[3]:  # noqa: PLR2004 — the local address column
            port = tokens[3].rsplit(":", 1)[1]
            if port.isdigit():
                ports.add(int(port))
    return ports


def disk_sizes(text: str) -> list[int]:
    """Disk sizes from ``lsblk -b -dn -o SIZE,TYPE``."""
    sizes = []
    for line in text.splitlines():
        tokens = line.split()
        if len(tokens) == 2 and tokens[1] == "disk" and tokens[0].isdigit():  # noqa: PLR2004
            sizes.append(int(tokens[0]))
    return sorted(sizes)


def _address(value: Any) -> Optional[str]:
    """A plain IPv4 or IPv6 literal, normalized; None for anything else,
    including an address with a scope id (``fe80::1%eth0``)."""
    text = str(value)
    if "%" in text or not re.match(r"^[0-9A-Fa-f.:]+$", text):
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _endpoint(value: str) -> Optional[str]:
    host, _, port = str(value).rpartition(":")
    address = _address(host.strip("[]"))
    if address and port.isdigit() and 0 < int(port) < 65536:  # noqa: PLR2004
        return f"{address}:{int(port)}"
    return None


SAFE_PATH = re.compile(r"^/[A-Za-z0-9._~/?=&%-]*$")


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


class Restore:
    """A package revision restored into an OpenStack project: the steps a
    validation and a recovery share. Disks stream from the store into Glance,
    checked on the way, and become volumes; security groups are recreated
    with their rules; servers boot level by level. Everything made is
    recorded in ``created`` for teardown."""

    def __init__(  # noqa: PLR0913
        self,
        command: dict[str, Any],
        box: Any,
        s3: Any,
        emit: Callable[..., Any],
        abort_requested: Callable[[], bool],
        settings: Any,
        parallel_restores: int = 4,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        """Prepare a restore of ``command`` in ``box`` (a ``Sandbox``)."""
        self.command = command
        self.operation = command["taskId"]
        self.box, self.s3, self.emit = box, s3, emit
        self.abort_requested = abort_requested
        self.settings = settings
        self.parallel_restores = max(1, parallel_restores)
        self.sleep = sleep
        self.prefix = sandbox.prefix(self.operation)
        self.created: dict[str, list[str]] = {kind: [] for kind in sandbox.KINDS}
        self.artifacts: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._percent = 0
        self._stop = threading.Event()
        self.clone_started: Optional[float] = None
        self.volume_gib: dict[tuple[str, int], int] = {}
        self.flavors: dict[str, tuple[str, int, int]] = {}
        self._open_group_id = ""
        # The disk each image was made for.
        self.image_disks: dict[str, tuple[str, int]] = {}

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

    def _name(self, *parts: str) -> str:
        return (self.prefix + "-".join(parts))[:255]

    def _volume_name(self, component: str, number: int) -> str:
        return self._name(component, str(number))

    def _revision(self, reader: package.PackageReader) -> str:
        wanted = (self.command.get("parameters") or {}).get("revision")
        if wanted:
            if not package.is_revision(wanted):
                msg = "the command names a revision that is not a revision name"
                raise Precondition(msg, "schema-invalid")
            return str(wanted)
        # The newest complete one: a revision being written has no index yet.
        for revision in reversed(reader.revisions()):
            try:
                reader.read(revision, "index.json")
            except Exception as e:
                if _missing(e):
                    continue
                raise
            return revision
        msg = "the store holds no complete package of this infosystem"
        raise Precondition(msg, "package-missing")

    @staticmethod
    def _vms(manifest: dict[str, Any]) -> list[dict[str, Any]]:
        return [
            c for c in (manifest.get("spec") or {}).get("components") or [] if c.get("type") == "vm"
        ]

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
        state = {"raw": 0, "reported": time.monotonic()}

        def on_chunk(raw_bytes: int) -> None:
            state["raw"] = raw_bytes
            if self._stop.is_set():
                raise _Stopped
            if time.monotonic() - state["reported"] >= PROGRESS_SECONDS:
                state["reported"] = time.monotonic()
                self.check_abort()
                report("reading", raw_bytes)

        # An upload broken off in transit cannot be resumed: Glance keeps the
        # image in "saving" and refuses a second PUT (409). The disk is read
        # again from the store into a new image instead, a few times.
        for attempt in range(1, UPLOAD_ATTEMPTS + 1):
            image_id = self._made(
                "images", self.box.create_image(self._name(component["name"], str(number)))
            )
            with self._lock:
                self.image_disks[image_id] = (component["name"], number)
            report("reading", 0)
            # Whatever stops the stream (a mismatch, an abort) reaches the
            # upload as an error inside the HTTP client; the original is kept.
            failure: list[BaseException] = []

            def stream(failure: list[BaseException] = failure) -> Iterator[bytes]:
                try:
                    yield from verified(reader.chunks(revision, path), path, entry, on_chunk)
                except GeneratorExit:
                    raise
                except BaseException as e:
                    failure.append(e)
                    raise

            try:
                stored = self.box.upload_image(image_id, stream())
            except Exception as e:
                if failure:
                    raise failure[0] from None
                if self._stop.is_set():
                    raise
                if attempt == UPLOAD_ATTEMPTS:
                    if failures.classify(e)[1] in ("unexpected", "cloud-api-error"):
                        msg = f"the upload of {path} broke off {UPLOAD_ATTEMPTS} times"
                        raise failures.Failure(
                            msg,
                            "image-upload-failed",
                            component=component["name"],
                            artifact=path,
                            resource="image",
                        ) from e
                    raise
                logger.warning(
                    "Upload of %s broke off (%s); retrying from the store (%d/%d)",
                    path,
                    type(e).__name__,
                    attempt + 1,
                    UPLOAD_ATTEMPTS,
                )
                self._discard_image(image_id)
                time.sleep(UPLOAD_RETRY_SECONDS * attempt)
                continue
            if failure:
                raise failure[0]
            break
        with self._lock:
            self.artifacts.append({"path": path, "verdict": PASSED})
        if raw_total and stored and stored != raw_total:
            # Landed short: a raw import has no integrity check of its own (§8.1).
            raise ChecksumMismatch(path)
        with self._lock:
            images[job[0]["name"], number] = image_id
            self._reading[path] = 1.0

    def _discard_image(self, image_id: str) -> None:
        """Delete a half-uploaded image now rather than at teardown."""
        try:
            self.box.delete_image(image_id)
        except Exception:
            logger.exception("Could not delete image %s; teardown will retry", image_id)
            return
        with self._lock:
            if image_id in self.created["images"]:
                self.created["images"].remove(image_id)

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
        size_gib = self._disk_gib(index, component, number)
        with self._lock:
            self.volume_gib[(component["name"], number)] = size_gib
        volume_id = self._made(
            "volumes",
            self.box.create_volume(
                self._volume_name(component["name"], number),
                images[component["name"], number],
                size_gib,
            ),
        )
        with self._lock:
            volumes[(component["name"], number)] = volume_id
        self._report_disk(component["name"], path, "stored", raw_total, raw_total)

    def _open_group(self) -> str:
        """A group that admits everything, for ports the source left unfiltered."""
        if not self._open_group_id:
            self._open_group_id = self._made(
                "groups", self.box.create_security_group(self._name("sg", "open"))
            )
            for direction in ("ingress", "egress"):
                for ethertype in ("IPv4", "IPv6"):
                    self.box.add_rule(self._open_group_id, direction=direction, ethertype=ethertype)
        return self._open_group_id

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

    def _disk_gib(self, index: dict[str, Any], component: dict[str, Any], number: int) -> int:
        entry = index["artifacts"][f"snapshots/vm/{component['name']}/disk-{number}"]
        raw = int(entry.get("uncompressedSizeBytes") or entry.get("sizeBytes") or 0)
        disk = component["disks"][number]
        return max(int(disk.get("sizeGiB") or 0), math.ceil(raw / GIB), 1)

    def _flavor(self, component: dict[str, Any]) -> tuple[str, int, int]:
        override = (self.settings.flavor_overrides or {}).get(component["name"])
        if override:
            return self.box.flavor(override)
        requirements = component.get("requirements") or {}
        cpu = int(requirements.get("cpu") or 1)
        ram_mib = int(math.ceil(float(requirements.get("memoryGiB") or 0.5) * 1024))
        return self.box.smallest_flavor(cpu, ram_mib)

    def _wait_booted(
        self, servers: dict[str, str]
    ) -> dict[str, tuple[Optional[str], Optional[str]]]:
        """Each server to ACTIVE and what its console says: booted (PASSED),
        broken (FAILED), or nothing conclusive (None, why)."""
        timeout = self.settings.boot_timeout
        started = time.monotonic()
        active_at: dict[str, float] = {}
        results: dict[str, tuple[Optional[str], Optional[str]]] = {}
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
                elif not text.strip() and now - active_at[name] > min(
                    timeout, SILENT_CONSOLE_SECONDS
                ):
                    results[name] = (None, "no-console-output")
                elif now - started > timeout:
                    results[name] = (None, "no-boot-marker")
            if len(results) < len(servers):
                self.sleep(POLL_SECONDS)
        return results


class Validation(Restore, GateWaiter):
    """One validation run."""

    noun = "validation"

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
        schema_path: Optional[str] = None,
        read_command: Optional[Callable[[], dict[str, Any]]] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        """Prepare a run of ``command`` in ``box`` (a ``Sandbox``). A run
        with gates re-reads its command with ``read_command``."""
        super().__init__(
            command, box, s3, emit, abort_requested, settings, parallel_restores, sleep
        )
        # Refused here, before anything is made, when a gate cannot be honoured.
        self.gates = operation_gates(command.get("manifest"), "validate")
        if self.gates and read_command is None:
            msg = "this validation has gates and no way to read their state"
            raise Precondition(msg, "unsupported-operation", gate=self.gates[0]["id"])
        self.read_command = read_command or (lambda: {"gates": [], "parameters": {}})
        self.clock = clock or time.monotonic
        # Seconds spent waiting for people, kept out of the level durations.
        self.waited = 0.0
        self.producer_version = producer_version
        self.signer = signer
        self.schema_path = schema_path
        self.checks: list[Check] = []
        self.durations: dict[str, float] = {}
        self.group_fidelity: list[dict[str, Any]] = []
        self.probe_flavor: tuple[str, int, int] = ("", 0, 0)
        self.private_key = ""
        self.keypair = ""
        self._probe_boot = 0.0

    # --- plumbing ------------------------------------------------------

    def _add(self, check: Check) -> Check:
        names = {c.name for c in self.checks}
        if check.name in names:
            n = 2
            while f"{check.name} #{n}" in names:
                n += 1
            check.name = f"{check.name} #{n}"
        self.checks.append(check)
        return check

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
                raise Precondition(msg, "package-missing") from e
            raise
        index_sha = hashlib.sha256(index_bytes).hexdigest()
        index = json.loads(index_bytes)
        expected = (self.command.get("parameters") or {}).get("indexChecksum")
        torn_down = True
        clone_seconds = 0.0
        t0 = time.monotonic()
        ended = False
        try:
            manifest = self._package_level(reader, revision, index, index_sha, expected)
            if manifest is not None:
                self._restore_and_check(reader, revision, index, manifest, t0)
        except Ended:
            # Waldur has failed the operation: tear down without a word.
            ended = True
            raise
        finally:
            if any(self.created.values()):
                if not ended:
                    self._progress("cleanup", 97)
                torn_down = teardown(self.box, self.created)
                if self.clone_started is not None:
                    clone_seconds = time.monotonic() - self.clone_started
        for level in LEVELS:
            self.durations.setdefault(level, 0.0)
        return self._finish(
            reader, revision, index, index_sha, expected, started_at, clone_seconds, torn_down
        )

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
        bad = []
        if package.identity_problem(index, self.command["infosystemId"], revision):
            # A copy of another revision or system: nothing is restored from it.
            self._add(Check("package", "index-identity", FAILED))
            bad.append("index.json")
            index = {}
        artifacts = index.get("artifacts") or {}
        small = {p: e for p, e in artifacts.items() if e.get("compression", "none") == "none"}
        named = [p for p in artifacts if package.is_artifact_path(p)]
        if len(named) != len(artifacts):
            # An index naming a path outside the package is not read from.
            bad.append("index.json")
            self.artifacts.append({"path": "index.json", "verdict": FAILED})
            small = {p: e for p, e in small.items() if p in named}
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
        """The manifest against the configured schema.

        Never the copy the package ships: whoever can write to the store
        could replace it with one that accepts anything.
        """
        import jsonschema  # noqa: PLC0415

        if not self.schema_path:
            return Check("package", "manifest-schema", SKIPPED, reason="no-schema")
        schema = json.loads(Path(self.schema_path).read_text())
        origin = "configured"
        errors = list(jsonschema.Draft202012Validator(schema).iter_errors(manifest))
        return Check(
            "package",
            "manifest-schema",
            FAILED if errors else PASSED,
            errors=len(errors),
            schema=origin,
        )

    def _missing_disks(self, manifest: dict[str, Any], artifacts: dict[str, Any]) -> list[str]:
        missing = []
        for component in self._vms(manifest):
            for index in range(len(component.get("disks") or [])):
                path = f"snapshots/vm/{component['name']}/disk-{index}"
                if path not in artifacts or not package.is_artifact_path(path):
                    missing.append(path if package.is_artifact_path(path) else "manifest.yaml")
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
        # Where the boot stops; refused here when it cannot stop where a gate is.
        plan = plan_boot(manifest, vms, self.gates)
        for warning in plan.warnings:
            logger.warning("Validation %s: %s", self.operation, warning)
        self._timed_wait("before-transfer")
        self._open(index, vms)
        volumes: dict[tuple[str, int], str] = {}
        try:
            self._restore_disks(reader, revision, index, jobs, volumes)
        except ChecksumMismatch as e:
            self.artifacts.append({"path": e.path, "verdict": FAILED})
            self._add(Check("package", "checksum", FAILED, failedArtifacts=1))
            self.durations["package"] = time.monotonic() - t0 - self.waited
            self._skip_rest(manifest, from_level=1)
            return
        self._add(Check("package", "checksum", PASSED, artifacts=len(self.artifacts)))
        self.durations["package"] = self._verified_at - t0 - self.waited

        self._timed_wait("after-restore")
        t1, waited = time.monotonic(), self.waited
        network = self._network(manifest, vms)
        boot = self._boot(manifest, vms, plan, volumes, network)
        self.durations["infrastructure"] = time.monotonic() - t1 - (self.waited - waited)
        self._timed_wait("before-checks")
        self._guest_levels(manifest, vms, network, boot)
        self._timed_wait("before-teardown")

    def _timed_wait(self, position: str) -> None:
        self._timed_gates([g for g in self.gates if g["position"] == position])

    def _timed_gates(self, gates: list[dict[str, Any]]) -> None:
        """Wait at ``gates``, counting the time apart from the levels'."""
        t0 = time.monotonic()
        try:
            self._wait_gates(gates)
        finally:
            self.waited += time.monotonic() - t0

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
            self.group_fidelity.append(
                self._rules(group_ids[name], name, groups[name], group_ids, cidr_map)
            )
        # The control probe: in a group every restored port admits, so it can
        # tell a target that listens from one that is filtered (§8.2a).
        control = self._made("groups", self.box.create_security_group(self._name("sg", "control")))
        for ethertype in ("IPv4", "IPv6"):
            self.box.add_rule(control, direction="egress", ethertype=ethertype)
        admit = self._made(
            "groups", self.box.create_security_group(self._name("sg", "admit-control"))
        )
        self.box.add_rule(admit, direction="ingress", ethertype="IPv4", remote_group_id=control)

        ports: dict[str, list[str]] = {}
        addresses: dict[str, dict[str, str]] = {}
        preserved: dict[str, bool] = {}
        for component in vms:
            name = component["name"]
            ports[name], addresses[name], preserved[name] = [], {}, True
            for number, row in enumerate(interfaces[name]):
                network_id, subnet_id = networks[row["network"]]
                captured = next((a["ip"] for a in row.get("addresses") or [] if a.get("ip")), None)
                groups_of_port = [
                    group_ids[g] for g in row.get("securityGroups") or [] if g in group_ids
                ]
                if not row.get("portSecurity", True):
                    # Port security stays on even where the source had it off:
                    # without it a restored guest could take the probe's
                    # address and read the probe's user-data (the run's key)
                    # from the metadata service. An allow-all group keeps
                    # the source's "no filtering" otherwise.
                    groups_of_port = [self._open_group()]
                port_id, ip = self.box.create_port(
                    self._name(name, str(number)),
                    network_id,
                    subnet_id,
                    captured if settings.addressing == "source" else None,
                    groups_of_port + [admit],
                    port_security=True,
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

    # --- the tenant ----------------------------------------------------

    def _open(self, index: dict[str, Any], vms: list[dict[str, Any]]) -> None:
        """The run's tenant, quotas for exactly this run, and its keypair."""
        self.check_abort()
        project = self.box.open()
        if project:
            self._made("projects", project)
        self.flavors = {c["name"]: self._flavor(c) for c in vms}
        self.probe_flavor = self.box.flavor(self.settings.probe_flavor)
        if project:
            disks = [(c, n) for c in vms for n in range(len(c.get("disks") or []))]
            topologies = [c.get("topology") or {} for c in vms]
            interfaces = sum(len(t.get("interfaces") or []) or 1 for t in topologies)
            networks = {
                i.get("network") for t in topologies for i in t.get("interfaces") or []
            } or {"default"}
            groups = {g["name"]: g for t in topologies for g in t.get("securityGroups") or []}
            rules = sum(len(g.get("rules") or []) for g in groups.values())
            spare = 2
            self.box.set_quotas(
                instances=len(vms) + 1 + spare,
                cores=sum(f[1] for f in self.flavors.values()) + self.probe_flavor[1] + spare,
                ram=sum(f[2] for f in self.flavors.values()) + self.probe_flavor[2] + 1024,
                volumes=len(disks) + spare,
                gigabytes=sum(self._disk_gib(index, c, n) for c, n in disks) + 10,
                networks=len(networks) + spare,
                ports=interfaces + len(networks) * 3 + 10,
                groups=len(groups) + 5,
                rules=rules + 20,
            )
        private, public = ssh_keypair()
        self.private_key = private
        self.keypair = self._made("keypairs", self.box.create_keypair(self._name("key"), public))

    # --- level 2: infrastructure ---------------------------------------

    def _boot(
        self,
        manifest: dict[str, Any],
        vms: list[dict[str, Any]],
        plan: BootPlan,
        volumes: dict[tuple[str, int], str],
        network: dict[str, Any],
    ) -> dict[str, tuple[Optional[str], Optional[str]]]:
        """Boot the VMs level by level of the ``depends-on`` graph
        (``bootOrder`` breaks ties), stopping at the gates the plan puts
        between them; per VM what its console says."""
        for check in self._declared(manifest, "infrastructure"):
            if check.get("type") not in ("vm-running", "guest-agent"):
                self._add(Check("infrastructure", check_name(check), SKIPPED, reason="unsupported"))
        components = {c["name"]: c for c in vms}
        boot: dict[str, tuple[Optional[str], Optional[str]]] = {}
        total = len(vms) or 1
        for number, batch in enumerate(plan.batches):
            self._timed_gates(plan.stops.get(number, []))
            self.check_abort()
            servers = {}
            for name in batch:
                component = components[name]
                disks = [volumes[(name, n)] for n in range(len(component.get("disks") or []))]
                server_id = self.box.create_server(
                    self._name(name),
                    self.flavors[name][0],
                    network["ports"][name],
                    volumes=disks,
                    key_name=self.keypair,
                )
                servers[name] = self._made("servers", server_id)
            boot.update(self._wait_booted(servers))
            self._progress(
                "restore", 60 + int(10 * len(boot) / total), itemsDone=len(boot), itemsTotal=total
            )
        self._timed_gates(plan.after)
        return boot

    # --- in the guests: levels 2-4 through the probe --------------------

    def _guest_levels(  # noqa: C901, PLR0912, PLR0915
        self,
        manifest: dict[str, Any],
        vms: list[dict[str, Any]],
        network: dict[str, Any],
        boot: dict[str, tuple[Optional[str], Optional[str]]],
    ) -> None:
        """Plan every in-guest check, run them from the probe, judge them."""
        settings = self.settings
        names = [c["name"] for c in vms]
        addresses: dict[str, dict[str, str]] = network["addresses"]
        hosts = {n: _literal(next(iter(addresses[n].values()))) for n in names}
        meta: dict[int, dict[str, Any]] = {}
        access: list[dict[str, Any]] = []
        phases: list[list[dict[str, Any]]] = [[], []]

        def add(
            phase: Optional[int], host: Optional[str], script: str, timeout: int, **info: Any
        ) -> None:
            i = len(meta)
            meta[i] = info
            row = {"i": i, "host": host, "script": script, "timeout": timeout, "kind": info["kind"]}
            for key in ("port", "expect"):
                if key in info:
                    row[key] = info[key]
            (access if phase is None else phases[phase]).append(row)

        flows: list[tuple[str, dict[str, Any]]] = []
        # Ports the checks name, per target; those a positive check names
        # must listen, the others are only evidence for negatives (§8.2a).
        served: dict[str, set[int]] = {n: set() for n in names}
        required: dict[str, set[int]] = {n: set() for n in names}
        for level in ("connectivity", "application"):
            for check in self._declared(manifest, level):
                flows.append((level, check))
                if check.get("type") in ("tcp", "http"):
                    target, port, _ = parse_target(str(check.get("target") or ""), check["type"])
                    if target in served and port:
                        served[target].add(port)
                        if check.get("expect", "reachable") != "blocked":
                            required[target].add(port)

        # Access with the run's key, then what each guest says about itself.
        for name in names:
            add(None, hosts[name], "true", 40, kind="access", component=name)
        for name in names:
            units = list((settings.guest_units or {}).get("*", []))
            units += [u for u in (settings.guest_units or {}).get(name, []) if u not in units]
            for unit in units:
                add(
                    0,
                    hosts[name],
                    f"systemctl is-active {_unit(unit)}",
                    30,
                    kind="unit",
                    component=name,
                    unit=unit,
                )
            expected = sorted(
                self.volume_gib[(name, n)] * GIB
                for n in range(len(self._component(vms, name).get("disks") or []))
            )
            add(
                0,
                hosts[name],
                "lsblk -b -dn -o SIZE,TYPE",
                30,
                kind="disks",
                component=name,
                expected=expected,
            )
            if served[name]:
                add(
                    0,
                    hosts[name],
                    "ss -ltnH 2>/dev/null || netstat -ltn 2>/dev/null",
                    30,
                    kind="listening",
                    component=name,
                    ports=sorted(served[name]),
                    required=sorted(required[name]),
                )

        # Flows: from the source VM itself, so its real group membership applies.
        for level, check in flows:
            kind = check.get("type")
            name = check_name(check)
            if kind == "script":
                run_on = check.get("runOn")
                if run_on not in hosts or not check.get("script"):
                    self._add(Check(level, name, SKIPPED, reason="target-not-restored"))
                    continue
                timeout = int(check.get("timeoutSeconds") or DEFAULT_CHECK_TIMEOUT)
                add(
                    1,
                    hosts[run_on],
                    str(check["script"]),
                    timeout,
                    kind="script",
                    level=level,
                    name=name,
                    component=run_on,
                )
                continue
            if kind not in ("tcp", "http"):
                self._add(Check(level, name, SKIPPED, reason="unsupported"))
                continue
            target, port, path = parse_target(str(check.get("target") or ""), kind)
            if target not in hosts or port is None:
                self._add(Check(level, name, SKIPPED, reason="target-not-restored"))
                continue
            if kind == "http" and not SAFE_PATH.match(path):
                self._add(Check(level, name, SKIPPED, reason="unsupported-path"))
                continue
            source = check.get("from") or CONTROL
            if source in hosts:
                mine = {row["network"] for row in network["interfaces"][source]}
                shared = [n for n in addresses[target] if n in mine]
                runner: Optional[str] = hosts[source]
            else:
                source, shared, runner = CONTROL, list(addresses[target]), None
            if not shared:
                # Only a router joined them at the source; there is none here.
                self._add(Check(level, name, SKIPPED, reason="no-shared-network"))
                continue
            ip = addresses[target][shared[0]]
            expect = check.get("expect") or "reachable"
            info = {
                "level": level,
                "name": name,
                "component": source,
                "target": target,
                "port": port,
                "expect": expect,
            }
            if kind == "http":
                status = int(check.get("expectStatus") or 200)
                add(
                    1,
                    runner,
                    http_script(ip, port, path, status, 5),
                    90,
                    kind="http",
                    status=status,
                    **info,
                )
            else:
                add(
                    1,
                    runner,
                    tcp_script(ip, port, 10 if expect == "reachable" else 3),
                    90,
                    kind="tcp",
                    **info,
                )

        # Isolation: nothing outside the run's networks answers.
        outside = [str(t) for t in (settings.isolation_targets or []) if _endpoint(str(t))]
        sources: list[str] = []
        for component in vms:
            topology = component.get("topology") or {}
            for row in topology.get("interfaces") or []:
                sources += [a for a in (row.get("floatingIps") or []) if _address(a)]
                if settings.addressing != "source":
                    sources += [
                        a["ip"] for a in row.get("addresses") or [] if _address(a.get("ip"))
                    ]
            sources += [
                n["gateway"] for n in topology.get("networks") or [] if _address(n.get("gateway"))
            ]
        sources = sorted(set(sources) - {ip for per in addresses.values() for ip in per.values()})
        for name in names:
            add(
                1,
                hosts[name],
                isolation_script(sources, outside),
                120,
                kind="isolation",
                component=name,
                level="connectivity",
                name=f"isolation {name}",
            )

        plan = {
            "users": list(settings.ssh_users),
            "accessSeconds": settings.guest_access_timeout,
            "access": access,
            "phases": phases,
        }
        results, times, finished = self._run_probe(plan, network)

        # --- judging ---
        def result(i: int) -> Optional[dict[str, Any]]:
            return results.get(i)

        reached: dict[str, bool] = {}
        reasons: dict[str, str] = {}
        for i, info in meta.items():
            if info["kind"] == "access":
                found = result(i)
                reached[info["component"]] = bool(found) and found.get("rc") == 0  # type: ignore[union-attr]
                reasons[info["component"]] = (
                    "probe-silent"
                    if not found
                    else "guest-rejected-key"
                    if found.get("out") == "auth"
                    else "no-ssh"
                )
        for name in names:
            hint, why = boot.get(name, (None, "not-booted"))
            if hint == FAILED:
                verdict, reason = FAILED, why
            elif hint == PASSED or reached.get(name):
                verdict, reason = PASSED, None
            elif why == "no-console-output":
                verdict, reason = INCONCLUSIVE, why
            else:
                verdict, reason = FAILED, why
            mode = None
            component = self._component(vms, name)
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
            self._add(
                Check(
                    "infrastructure",
                    f"guest-access {name}",
                    PASSED if reached.get(name) else INCONCLUSIVE,
                    **({} if reached.get(name) else {"reason": reasons.get(name, "probe-silent")}),
                )
            )

        established: set[tuple[str, int]] = set()
        judged: list[tuple[dict[str, Any], Optional[dict[str, Any]]]] = [
            (meta[i], result(i)) for i in sorted(meta)
        ]
        for info, found in judged:
            if info["kind"] == "listening" and found and "rc" in found:
                open_ports = listening_ports(str(found.get("out") or ""))
                for port in info["ports"]:
                    if port in open_ports:
                        established.add((info["component"], port))
            if (
                info["kind"] in ("tcp", "http")
                and info["expect"] == "reachable"
                and found
                and "rc" in found
            ):
                if self._flow_verdict(info, found) == PASSED:
                    established.add((info["target"], info["port"]))

        for info, found in judged:
            kind = info["kind"]
            if kind == "access":
                continue
            level = info.get("level", "infrastructure")
            if found is None:
                names_ = self._names_for(info)
                for check_name_ in names_:
                    self._add(Check(level, check_name_, INCONCLUSIVE, reason="probe-silent"))
                continue
            if "skipped" in found:
                for check_name_ in self._names_for(info):
                    self._add(Check(level, check_name_, INCONCLUSIVE, reason="no-guest-access"))
                continue
            out = str(found.get("out") or "")
            if kind == "unit":
                good = found.get("rc") == 0 and out.strip() == "active"
                self._add(
                    Check(
                        level,
                        f"unit {info['component']} {info['unit']}",
                        PASSED if good else FAILED,
                    )
                )
            elif kind == "disks":
                good = disk_sizes(out) == info["expected"]
                self._add(
                    Check(
                        level,
                        f"disks {info['component']}",
                        PASSED if good else FAILED,
                        disks=len(info["expected"]),
                    )
                )
            elif kind == "listening":
                open_ports = listening_ports(out)
                for port in info["required"]:
                    self._add(
                        Check(
                            level,
                            f"listening {info['component']}:{port}",
                            PASSED if port in open_ports else FAILED,
                        )
                    )
            elif kind == "isolation":
                good = out.strip().endswith("leaks=0")
                self._add(Check(level, info["name"], PASSED if good else FAILED))
            elif kind == "script":
                self._add(
                    Check(
                        level,
                        info["name"],
                        PASSED if found.get("rc") == 0 else FAILED,
                        exitCode=found.get("rc"),
                    )
                )
            elif info["expect"] == "blocked":
                outcome = out.split()[-1] if out.split() else "none"
                if outcome == "open":
                    verdict, why = FAILED, "connected"
                elif (info["target"], info["port"]) in established:
                    verdict, why = PASSED, "listener-established"
                else:
                    # Closed and denied look alike from outside (§8.2a).
                    verdict, why = INCONCLUSIVE, "listener-not-established"
                self._add(Check(level, info["name"], verdict, outcome=outcome, reason=why))
            else:
                self._add(
                    Check(
                        level,
                        info["name"],
                        self._flow_verdict(info, found),
                        outcome=out.split()[-1] if out.split() else "none",
                    )
                )

        # Level times: the probe's boot and access go to infrastructure, its
        # local checks too; the flows to the levels that had any.
        self.durations["infrastructure"] = (
            self.durations.get("infrastructure", 0.0)
            + self._probe_boot
            + times.get("access", 0.0)
            + times.get("phase-0", 0.0)
        )
        for level in ("connectivity", "application"):
            if any(info.get("level") == level for info in meta.values()):
                self.durations[level] = times.get("phase-1", 0.0)
        if not finished:
            logger.warning("The probe did not finish; its missing checks are inconclusive")

    @staticmethod
    def _component(vms: list[dict[str, Any]], name: str) -> dict[str, Any]:
        return next(c for c in vms if c["name"] == name)

    @staticmethod
    def _names_for(info: dict[str, Any]) -> list[str]:
        kind = info["kind"]
        if kind == "unit":
            return [f"unit {info['component']} {info['unit']}"]
        if kind == "disks":
            return [f"disks {info['component']}"]
        if kind == "listening":
            return [f"listening {info['component']}:{port}" for port in info["required"]]
        return [info["name"]]

    @staticmethod
    def _flow_verdict(info: dict[str, Any], found: dict[str, Any]) -> str:
        words = str(found.get("out") or "").split()
        if info["kind"] == "http":
            status = words[0] if words else ""
            return PASSED if status == str(info["status"]) else FAILED
        return PASSED if words and words[-1] == "open" else FAILED

    def _run_probe(
        self, plan: dict[str, Any], network: dict[str, Any]
    ) -> tuple[dict[int, dict[str, Any]], dict[str, float], bool]:
        """Boot the probe, wait for its results; teardown deletes it."""
        settings = self.settings
        t0 = time.monotonic()
        self._probe_boot = 0.0
        ports = []
        for number, name in enumerate(sorted(network["networks"])):
            network_id, subnet_id = network["networks"][name]
            port_id, _ = self.box.create_port(
                self._name("probe", str(number)), network_id, subnet_id, None, [network["control"]]
            )
            ports.append(self._made("ports", port_id))
        server_id = self._made(
            "servers",
            self.box.create_server(
                self._name("probe"),
                self.probe_flavor[0],
                ports,
                image_id=self.box.image_id(settings.probe_image),
                user_data=probe_user_data(self.private_key, plan),
            ),
        )
        rows = len(plan["access"]) + sum(len(p) for p in plan["phases"])
        deadline = t0 + settings.boot_timeout + settings.guest_access_timeout + 2 * 120 + 120
        results: dict[int, dict[str, Any]] = {}
        times: dict[str, float] = {}
        done = False
        while True:
            self.check_abort()
            if self.box.server_status(server_id) == "ERROR":
                break
            text = self.box.console(server_id)
            if not self._probe_boot and "DRIM-PROBE" in text:
                self._probe_boot = time.monotonic() - t0
            results, times, done = read_probe(text)
            self._progress(
                "verify",
                72 + int(24 * len(results) / (rows or 1)),
                itemsDone=len(results),
                itemsTotal=rows,
            )
            if done or time.monotonic() > deadline:
                break
            self.sleep(POLL_SECONDS)
        return results, times, done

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
                {
                    **{k: v for k, v in lv.items() if k != "checks"},
                    "checks": [c.report() for c in lv["checks"]],
                }
                for lv in levels
            ],
            "artifacts": sorted(self.artifacts, key=lambda a: a["path"]),
            "securityGroups": self.group_fidelity,
            "producer": {"name": "waldur-drim-agent", "version": self.producer_version},
            "signature": {
                "algorithm": ALGORITHM,
                "publicKeyFingerprint": self.signer.fingerprint(),
            },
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
                {
                    "level": lv["level"],
                    "verdict": lv["verdict"],
                    "durationSeconds": lv["durationSeconds"],
                }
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


def _unit(name: str) -> str:
    """A unit name, safe to put on a command line."""
    if not re.match(r"^[A-Za-z0-9@._:-]+$", name):
        msg = f"not a unit name: {name!r}"
        raise Precondition(msg, "schema-invalid")
    return name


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
