"""A backup: the infosystem's VMs as one package revision.

Per volume a Cinder snapshot, read into the package one of two ways:

- **RBD** (``rbd`` configured): the snapshot is read straight from Ceph, where
  Cinder keeps it as ``<pool>/volume-<id>@snapshot-<id>``. One read, and
  unallocated extents cost next to nothing.
- **Glance**: a temporary volume from the snapshot, Cinder's upload-to-image
  (raw), and the image streamed; works with any Cinder backend, but copies
  the provisioned size twice before the package sees a byte.

Consistency is recorded, not assumed (§6.6): ``crash`` takes every snapshot
in one tight loop (``independent-snapshots``); ``quiesced`` powers the VMs
off, snapshots them and starts them again in boot order (``vm-poweroff``).
Every temporary snapshot, volume and image is deleted, and a stopped VM
started again, on every exit path.
"""

from __future__ import annotations

import copy
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from waldur_drim_agent import package
from waldur_drim_agent.cloud import Cloud, RbdReader, rbd_id
from waldur_drim_agent.failures import Precondition

logger = logging.getLogger(__name__)

QUIESCED = "quiesced"
# How often a disk being read reports its bytes.
PROGRESS_SECONDS = 10


class Aborted(Exception):
    """Waldur asked the operation to stop."""


class _Stopped(Exception):
    """Another disk failed or the run was aborted; this one stops quietly."""


# What a store's encryption setting means for this agent. It encrypts
# nothing itself yet: "sse-kms" is the store's own server-side encryption,
# which the agent asks for on every object and the store must confirm.
SERVER_SIDE = "sse-kms"
CLIENT_SIDE = "client-side"


def refuse_unapplied_encryption(store: dict[str, Any]) -> None:
    """Refuse a backup to a store that asks for client-side encryption: the
    package would be written in plain text and labelled encrypted."""
    if store.get("encryption") == CLIENT_SIDE:
        msg = (
            "the store asks for client-side encryption, which this DR service "
            "does not implement; nothing was written"
        )
        raise Precondition(msg, "unsupported-operation", resource="store")


def recorded_encryption(store: dict[str, Any]) -> str:
    """The encryption a package records: only what holds for its bytes."""
    return SERVER_SIDE if store.get("encryption") == SERVER_SIDE else "none"


def store_encryption(store: dict[str, Any]) -> dict[str, str]:
    """What every write to the store asks for, so that the record holds."""
    if store.get("encryption") != SERVER_SIDE:
        return {}
    return package.server_side_encryption(store.get("kms_key_id"))


def revision_now() -> str:
    """A revision name from the current time."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H-%M-%SZ")


class Backup:
    """One backup run."""

    def __init__(
        self,
        command: dict[str, Any],
        cloud: Cloud,
        s3: Any,
        emit: Callable[..., Any],
        abort_requested: Callable[[], bool],
        producer_version: str,
        schema_path: Optional[str] = None,
        rbd: Optional[RbdReader] = None,
        parallel_disks: int = 4,
        allowed_projects: Optional[list[str]] = None,
    ) -> None:
        """Prepare a run of ``command``; only servers and volumes of
        ``allowed_projects`` are touched."""
        self.allowed_projects = set(allowed_projects or [])
        self.rbd = rbd
        self.parallel_disks = parallel_disks
        self.command = command
        self.cloud, self.s3, self.emit = cloud, s3, emit
        self.abort_requested = abort_requested
        self.producer_version = producer_version
        self.schema_path = schema_path
        self.journal: list[str] = []
        self.started = time.monotonic()

    def log(self, line: str) -> None:
        """Add a line to the package's ``logs/backup.log``."""
        # list.append is atomic; lines from parallel disks interleave by time.
        self.journal.append(f"{time.monotonic() - self.started:8.1f}s {line}")
        logger.info(line)

    def check_abort(self) -> None:
        """Stop if Waldur asked to."""
        if self.abort_requested():
            raise Aborted

    def _name(self, component: dict[str, Any], index: int) -> str:
        return f"drim-{self.command['taskId'][:8]}-{component['name']}-{index}"

    @staticmethod
    def _vms(manifest: dict[str, Any]) -> list[tuple[dict[str, Any], list[str]]]:
        """Each VM component with its volume ids in disk order."""
        result = []
        for component in manifest["spec"]["components"]:
            if component.get("type") != "vm":
                continue
            source = component.get("source") or {}
            volumes = source.get("volumes") or []
            if not volumes:
                msg = f"{component['name']}: no volumes to capture"
                raise Precondition(msg, "schema-invalid", component=component["name"])
            if len(volumes) != len(component["disks"]):
                msg = f"{component['name']}: the volumes do not match the disks"
                raise Precondition(msg, "schema-invalid", component=component["name"])
            result.append((component, [str(volume.get("id") or "") for volume in volumes]))
        if not result:
            msg = "the manifest has no VM to capture"
            raise Precondition(msg, "schema-invalid")
        return result

    def _check_projects(self, vms: list[tuple[dict[str, Any], list[str]]]) -> None:
        """Refuse, before touching anything, a server or volume outside the
        allowed projects: the ids come from Waldur, the credentials reach
        every project."""
        if not self.allowed_projects:
            msg = "no openstack.allowed_projects are configured"
            raise Precondition(msg, "project-not-allowed")
        for component, volume_ids in vms:
            checks = [("volume", v, self.cloud.volume_project) for v in volume_ids]
            server = (component.get("source") or {}).get("serverId")
            if server:
                checks.append(("server", server, self.cloud.server_project))
            for kind, resource_id, project_of in checks:
                if project_of(resource_id) not in self.allowed_projects:
                    msg = f"{component['name']}: the {kind} is not in an allowed project"
                    raise Precondition(
                        msg,
                        "project-not-allowed",
                        component=component["name"],
                        resource="compute" if kind == "server" else "volume",
                    )

    def _export_all(
        self,
        jobs: list[tuple[dict[str, Any], int, str, str]],
        writer: package.PackageWriter,
        volumes: list[str],
        images: list[str],
    ) -> None:
        """Every disk into the package, ``parallel_disks`` at a time.

        The first failure, or an abort, stops the others at their next chunk;
        what they made is cleaned up by the caller.
        """
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._total = len(jobs) or 1
        self._done = 0
        self._reading: dict[str, float] = {}
        workers = max(1, min(self.parallel_disks, len(jobs) or 1))
        self.log(f"{len(jobs)} disks, {workers} at a time")
        errors: list[BaseException] = []
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="drim-disk") as pool:
            futures = [pool.submit(self._export_one, job, writer, volumes, images) for job in jobs]
            for future in as_completed(futures):
                error = future.exception()
                if error is not None and not isinstance(error, _Stopped):
                    errors.append(error)
                    self._stop.set()
        if errors:
            aborted = [e for e in errors if isinstance(e, Aborted)]
            raise aborted[0] if aborted else errors[0]

    def _percent(self) -> int:
        """Overall progress: stored disks, plus the share of those being read."""
        share = (self._done + sum(self._reading.values())) / self._total
        return min(95, 5 + int(90 * share))

    def _export_one(
        self,
        job: tuple[dict[str, Any], int, str, str],
        writer: package.PackageWriter,
        volumes: list[str],
        images: list[str],
    ) -> None:
        component, index, volume_id, snapshot_id = job
        if self._stop.is_set():
            raise _Stopped
        self.check_abort()
        cloud = self.cloud
        path = f"snapshots/vm/{component['name']}/disk-{index}"
        size = cloud.snapshot_size_bytes(snapshot_id)

        def report(step: str, read: int) -> None:
            # Counted and posted under one lock, so the percent Waldur sees
            # never goes backwards between disks.
            with self._lock:
                if step == "reading":
                    self._reading[path] = min(1.0, read / size) if size else 0.0
                else:
                    self._reading.pop(path, None)
                if step == "stored":
                    self._done += 1
                self.emit(
                    "progress",
                    stage="upload",
                    progressPercent=self._percent(),
                    detail={
                        "component": component["name"],
                        "artifact": path,
                        "step": step,
                        "bytesDone": read,
                        "bytesTotal": size,
                        "itemsDone": self._done,
                        "itemsTotal": self._total,
                    },
                )

        image_id = temporary = None
        try:
            if self.rbd is not None:
                chunks = self.rbd.chunks(volume_id, snapshot_id)
            else:
                report("preparing", 0)
                name = self._name(component, index)
                temporary = cloud.volume_from_snapshot(snapshot_id, name)
                with self._lock:
                    volumes.append(temporary)
                image_id = cloud.upload_to_image(temporary, name)
                with self._lock:
                    images.append(image_id)
                chunks = cloud.image_chunks(image_id)
            report("reading", 0)
            stream = writer.stream(path)
            reported = time.monotonic()
            try:
                for chunk in chunks:
                    if self._stop.is_set():
                        raise _Stopped
                    stream.write(chunk)
                    if time.monotonic() - reported >= PROGRESS_SECONDS:
                        reported = time.monotonic()
                        self.check_abort()
                        report("reading", stream.raw_size)
                entry = stream.finish()
            except BaseException:
                stream.abort()
                raise
            disk = component["disks"][index]
            with self._lock:
                writer.add_streamed(path, entry)
            writer.put_json(
                f"{path}.meta.json",
                {
                    "role": disk["role"],
                    "name": disk["name"],
                    "virtualSizeBytes": entry["uncompressedSizeBytes"],
                    "format": entry["format"],
                    "compression": entry["compression"],
                    "uncompressedSha256": entry["uncompressedSha256"],
                    "source": {"volumeId": volume_id, "snapshotId": snapshot_id},
                },
            )
            self.log(f"{path}: {entry['uncompressedSizeBytes']} B raw, {entry['sizeBytes']} B gzip")
            report("stored", entry["uncompressedSizeBytes"])
        finally:
            if image_id is not None:
                cloud.delete_image(image_id)
                with self._lock:
                    images.remove(image_id)
            if temporary is not None:
                cloud.delete_volume(temporary)
                with self._lock:
                    volumes.remove(temporary)

    def run(self) -> dict[str, Any]:  # noqa: C901 — one pass, in order
        """Capture, upload and describe; returns the ``package-stored`` fields."""
        manifest = copy.deepcopy(self.command["manifest"])
        store = self.command["store"]
        vms = self._vms(manifest)
        quiesced = any((c.get("consistency") or {}).get("requested") == QUIESCED for c, _ in vms)
        writer = package.PackageWriter(
            self.s3,
            store["bucket"],
            manifest["metadata"]["id"],
            revision_now(),
            store_encryption(store),
        )
        snapshots: list[str] = []
        volumes: list[str] = []
        images: list[str] = []
        stopped: list[tuple[str, int]] = []
        cloud = self.cloud
        if self.rbd is not None:
            # The ids reach the rbd command line, maybe a remote shell.
            for component, volume_ids in vms:
                for volume_id in volume_ids:
                    try:
                        rbd_id(volume_id)
                    except ValueError as e:
                        msg = f"{component['name']}: a volume id is not a Cinder id"
                        raise Precondition(
                            msg, "schema-invalid", component=component["name"]
                        ) from e
        self._check_projects(vms)
        try:
            # --- snapshot: all of them together, as close in time as possible
            self.emit("progress", stage="snapshot", progressPercent=2)
            if quiesced:
                for component, _ in vms:
                    server_id = component["source"]["serverId"]
                    cloud.stop(server_id)
                    stopped.append((server_id, component["restore"]["bootOrder"]))
                    self.log(f"stopped {component['name']}")
            taken: dict[tuple[str, int], str] = {}
            first: Optional[float] = None
            last: Optional[float] = None
            for component, volume_ids in vms:
                for index, volume_id in enumerate(volume_ids):
                    snapshot_id = cloud.snapshot(volume_id, self._name(component, index))
                    now = time.monotonic()
                    first = first if first is not None else now
                    last = now
                    snapshots.append(snapshot_id)
                    taken[(component["name"], index)] = snapshot_id
            for snapshot_id in snapshots:
                cloud.wait_snapshot(snapshot_id)
            skew_ms = int(((last or 0) - (first or 0)) * 1000)
            self.log(f"{len(snapshots)} snapshots, {skew_ms} ms apart at most")
            for server_id, _ in sorted(stopped, key=lambda s: s[1]):
                cloud.start(server_id)
                self.log(f"started {server_id}")
            stopped.clear()
            consistency: dict[str, Any] = {
                "achieved": QUIESCED if quiesced else "crash",
                "method": "vm-poweroff" if quiesced else "independent-snapshots",
            }
            if not quiesced:
                consistency["skewObservedMs"] = skew_ms
            for component, _ in vms:
                component.setdefault("consistency", {}).update(consistency)

            # --- upload: each snapshot read into the package, a few at a time
            jobs = [
                (component, index, volume_id, taken[(component["name"], index)])
                for component, volume_ids in vms
                for index, volume_id in enumerate(volume_ids)
            ]
            self._export_all(jobs, writer, volumes, images)

            self.emit(
                "progress",
                stage="upload",
                progressPercent=96,
                detail={
                    "step": "finalizing",
                    "itemsDone": len(snapshots),
                    "itemsTotal": len(snapshots),
                },
            )
            writer.put("logs/backup.log", "\n".join(self.journal).encode() + b"\n", "text/plain")
            stored = writer.finish(
                manifest,
                capture={
                    "mode": "full",
                    "method": (
                        f"rbd-{'export-diff' if self.rbd.mode == 'diff' else 'export'}"
                        if self.rbd
                        else "volume-upload-to-image"
                    ),
                },
                producer={
                    "name": "waldur-drim-agent",
                    "version": self.producer_version,
                },
                tools={
                    "waldur-drim-agent": self.producer_version,
                    "export": (
                        "rbd export-diff from zero of the cinder snapshot, rebuilt as raw"
                        if self.rbd and self.rbd.mode == "diff"
                        else "rbd export of the cinder snapshot"
                        if self.rbd
                        else "cinder upload-to-image (raw), glance image-data"
                    ),
                    "compression": "zlib gzip, level 1",
                },
                encryption=recorded_encryption(store),
                schema_path=self.schema_path,
            )
            stored["consistency"] = {c["name"]: c["consistency"] for c, _ in vms}
            return stored
        finally:
            for server_id, _ in sorted(stopped, key=lambda s: s[1]):
                try:
                    cloud.start(server_id)
                except Exception:
                    logger.exception("Could not restart %s", server_id)
            for image_id in images:
                try:
                    cloud.delete_image(image_id)
                except Exception:
                    logger.exception("Could not delete image %s", image_id)
            for volume_id in volumes:
                try:
                    cloud.delete_volume(volume_id)
                except Exception:
                    logger.exception("Could not delete volume %s", volume_id)
            for snapshot_id in snapshots:
                try:
                    cloud.delete_snapshot(snapshot_id)
                except Exception:
                    logger.exception("Could not delete snapshot %s", snapshot_id)
