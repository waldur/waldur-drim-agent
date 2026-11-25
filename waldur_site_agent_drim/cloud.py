"""The OpenStack calls a capture needs, through openstacksdk."""

from __future__ import annotations

import re
import shlex
import subprocess
import threading
import time
from collections.abc import Iterator
from typing import Any, Callable, Optional

from waldur_site_agent_drim import rbddiff
from waldur_site_agent_drim.failures import WaitFailed, WaitTimeout, resource_of

POLL_SECONDS = 3
SNAPSHOT_TIMEOUT = 30 * 60
VOLUME_TIMEOUT = 30 * 60
IMAGE_TIMEOUT = 3 * 60 * 60
SERVER_TIMEOUT = 15 * 60
CHUNK_BYTES = 4 * 1024 * 1024

FAILED = ("error", "ERROR", "killed", "deleted")
# Cinder volume and snapshot ids, and a Ceph pool name: what may reach the
# rbd command line, which may run in a remote shell.
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
POOL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def rbd_id(value: str) -> str:
    """A Cinder id fit for the rbd command line, else ValueError."""
    if not UUID.match(str(value)):
        msg = f"not a Cinder id: {value!r}"
        raise ValueError(msg)
    return str(value)


class Cloud:
    """Snapshots, temporary volumes and images, and servers' power."""

    def __init__(self, cloud: str, connect: Optional[Callable[..., Any]] = None) -> None:
        """Open a connection to the ``clouds.yaml`` entry ``cloud``."""
        if connect is None:
            import openstack  # noqa: PLC0415 — heavy, and only the agent needs it

            connect = openstack.connect
        self.conn = connect(cloud=cloud)

    @staticmethod
    def _wait(read: Callable[[], str], wanted: tuple, timeout: int, what: str) -> str:
        deadline = time.monotonic() + timeout
        while True:
            status = read()
            if status in wanted:
                return status
            if status in FAILED:
                msg = f"{what} went to {status}"
                raise WaitFailed(msg, resource_of(what) or "compute")
            if time.monotonic() > deadline:
                msg = f"{what} still {status}"
                raise WaitTimeout(msg, resource_of(what) or "compute")
            time.sleep(POLL_SECONDS)

    def volume_project(self, volume_id: str) -> str:
        """The project a volume belongs to."""
        return str(self.conn.block_storage.get_volume(volume_id).project_id or "")

    def server_project(self, server_id: str) -> str:
        """The project a server belongs to."""
        return str(self.conn.compute.get_server(server_id).project_id or "")

    def snapshot(self, volume_id: str, name: str) -> str:
        """Start a snapshot of a volume, attached or not."""
        return self.conn.block_storage.create_snapshot(
            volume_id=volume_id, name=name, force=True
        ).id

    def wait_snapshot(self, snapshot_id: str) -> None:
        """Wait until the snapshot is usable."""
        self._wait(
            lambda: self.conn.block_storage.get_snapshot(snapshot_id).status,
            ("available",),
            SNAPSHOT_TIMEOUT,
            f"snapshot {snapshot_id}",
        )

    def snapshot_size_bytes(self, snapshot_id: str) -> int:
        """The snapshot's provisioned size."""
        return self.conn.block_storage.get_snapshot(snapshot_id).size * 1024**3

    def volume_from_snapshot(self, snapshot_id: str, name: str) -> str:
        """A temporary volume holding the snapshot, once it is available."""
        snapshot = self.conn.block_storage.get_snapshot(snapshot_id)
        volume = self.conn.block_storage.create_volume(
            size=snapshot.size, snapshot_id=snapshot_id, name=name
        )
        self.wait_volume(volume.id)
        return volume.id

    def wait_volume(self, volume_id: str) -> None:
        """Wait until the volume is available."""
        self._wait(
            lambda: self.conn.block_storage.get_volume(volume_id).status,
            ("available",),
            VOLUME_TIMEOUT,
            f"volume {volume_id}",
        )

    def upload_to_image(self, volume_id: str, name: str) -> str:
        """Cinder's upload-to-image, raw, waited for until the image is active."""
        result = self.conn.block_storage.upload_volume_to_image(
            volume_id,
            name,
            force=True,
            disk_format="raw",
            container_format="bare",
        )
        image_id = result["image_id"]
        self._wait(
            lambda: self.conn.image.get_image(image_id).status,
            ("active",),
            IMAGE_TIMEOUT,
            f"image {image_id}",
        )
        self.wait_volume(volume_id)
        return image_id

    def image_chunks(self, image_id: str) -> Iterator[bytes]:
        """The image's bytes, streamed."""
        response = self.conn.image.download_image(image_id, stream=True)
        yield from response.iter_content(chunk_size=CHUNK_BYTES)

    def delete_image(self, image_id: str) -> None:
        """Delete an image; gone already is fine."""
        self.conn.image.delete_image(image_id, ignore_missing=True)

    def delete_volume(self, volume_id: str) -> None:
        """Delete a volume; gone already is fine."""
        self.conn.block_storage.delete_volume(volume_id, ignore_missing=True)

    def delete_snapshot(self, snapshot_id: str) -> None:
        """Delete a snapshot; gone already is fine."""
        self.conn.block_storage.delete_snapshot(snapshot_id, ignore_missing=True)

    def server_status(self, server_id: str) -> str:
        """The server's status, ``ACTIVE`` or ``SHUTOFF`` among others."""
        return self.conn.compute.get_server(server_id).status

    def stop(self, server_id: str) -> None:
        """Power the server off and wait for it."""
        if self.server_status(server_id) != "SHUTOFF":
            self.conn.compute.stop_server(server_id)
        self._wait(
            lambda: self.server_status(server_id),
            ("SHUTOFF",),
            SERVER_TIMEOUT,
            f"server {server_id}",
        )

    def start(self, server_id: str) -> None:
        """Power the server on, unless it is on."""
        if self.server_status(server_id) == "SHUTOFF":
            self.conn.compute.start_server(server_id)


class RbdReader:
    """Reads a Cinder snapshot from Ceph by running ``rbd``.

    ``command`` is how to run ``rbd``, locally or over SSH on a host that
    reaches Ceph; the export's arguments are appended. ``mode`` ``diff``
    (the default) runs ``export-diff`` from zero and rebuilds the raw disk
    here (see ``rbddiff``), moving only allocated data; ``export`` moves the
    whole provisioned size.
    """

    def __init__(
        self,
        pool: str,
        command: list[str],
        mode: str = "diff",
        popen: Optional[Callable[..., Any]] = None,
    ) -> None:
        """Keep the command; ``popen`` is for tests."""
        self.pool, self.command, self.mode = pool, command, mode
        self.popen = popen or subprocess.Popen

    def argv(self, volume_id: str, snapshot_id: str) -> list[str]:
        """The full command for one snapshot.

        The ids are checked to be UUIDs and every appended argument is
        shell-quoted, so each stays one token when ``command`` is ssh and a
        remote shell parses the line.
        """
        if not POOL.match(self.pool):
            msg = f"not a pool name: {self.pool!r}"
            raise ValueError(msg)
        spec = f"{self.pool}/volume-{rbd_id(volume_id)}@snapshot-{rbd_id(snapshot_id)}"
        verb = "export-diff" if self.mode == "diff" else "export"
        return [*self.command, *(shlex.quote(a) for a in (verb, "--no-progress", spec, "-"))]

    def chunks(self, volume_id: str, snapshot_id: str) -> Iterator[bytes]:
        """The snapshot's raw bytes; raises if the command fails."""
        argv = self.argv(volume_id, snapshot_id)
        process = self.popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stdout, stderr = process.stdout, process.stderr
        if stdout is None or stderr is None:
            msg = "the rbd command has no pipes"
            raise RuntimeError(msg)
        # Drained alongside, so a chatty rbd never blocks on a full pipe.
        errors: list[bytes] = []
        drain = threading.Thread(target=lambda: errors.append(stderr.read()), daemon=True)
        drain.start()
        try:
            if self.mode == "diff":
                yield from rbddiff.raw_chunks(stdout)
                # Anything after the end record is not ours to ignore.
                if stdout.read(1):
                    msg = "data after the end of the diff stream"
                    raise rbddiff.DiffFormatError(msg)
            else:
                while True:
                    chunk = stdout.read(CHUNK_BYTES)
                    if not chunk:
                        break
                    yield chunk
        except BaseException:
            process.kill()
            raise
        finally:
            stdout.close()
        code = process.wait()
        drain.join(timeout=10)
        stderr.close()
        if code != 0:
            detail = b"".join(errors).decode(errors="replace")[-2000:]
            msg = f"rbd {argv[-3]} failed ({code}): {detail}"
            raise RuntimeError(msg)
