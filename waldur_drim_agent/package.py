"""Writing a DRIM package to S3 (packageFormatVersion 2.0.0).

A disk is streamed: each chunk is hashed as read (``uncompressedSha256``),
gzip-compressed, hashed again as sent (``sha256``) and uploaded in multipart
parts, so nothing is staged on disk or held whole in memory. Artifact names
carry no codec; ``index.json`` declares format and compression for each.
"""

from __future__ import annotations

import hashlib
import json
import re
import zlib
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any, Optional

import yaml

from waldur_drim_agent.failures import Precondition

PACKAGE_FORMAT_VERSION = "2.0.0"
# What may become part of an object key: names from Waldur and from a
# package's own index are checked against these before use.
REVISION = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}Z$")
INFOSYSTEM_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
# Segments of letters, digits, dot, dash and underscore, none starting with a
# dot: no "..", no leading "/", no empty segment.
ARTIFACT_PATH = re.compile(
    r"^(?=.{1,255}$)[A-Za-z0-9_-][A-Za-z0-9._-]*(/[A-Za-z0-9_-][A-Za-z0-9._-]*)*$"
)


def is_revision(value: Any) -> bool:
    """A revision name: a UTC timestamp, ``2026-11-25T04-12-00Z``."""
    return isinstance(value, str) and bool(REVISION.match(value))


def is_artifact_path(value: Any) -> bool:
    """A path inside a package that cannot leave it."""
    return isinstance(value, str) and bool(ARTIFACT_PATH.match(value))


def _checked(kind: str, value: Any, valid: bool) -> str:
    if not valid:
        msg = f"not a valid {kind}: {value!r}"
        raise ValueError(msg)
    return str(value)


# S3's minimum part is 5 MiB; larger parts mean fewer requests.
PART_SIZE = 64 * 1024 * 1024
# Parts in flight while the next is read and compressed: memory is about
# (UPLOADS_IN_FLIGHT + 1) * PART_SIZE.
UPLOADS_IN_FLIGHT = 2


def s3_client(endpoint: str, region: str, access_key: str, secret_key: str, verify: bool) -> Any:
    """A boto3 client for an S3-compatible store, path-style."""
    import boto3  # noqa: PLC0415 — only the agent needs it
    from botocore.config import Config  # noqa: PLC0415

    return boto3.client(
        "s3",
        endpoint_url=endpoint,
        region_name=region or "garage",
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        verify=verify,
        config=Config(
            s3={"addressing_style": "path"},
            signature_version="s3v4",
            # Stores other than AWS often refuse the default CRC trailers.
            request_checksum_calculation="when_required",
            response_checksum_validation="when_required",
            read_timeout=300,
            retries={"max_attempts": 5, "mode": "standard"},
        ),
    )


SSE_KMS = "aws:kms"


def server_side_encryption(kms_key_id: Optional[str] = None) -> dict[str, str]:
    """The arguments that ask the store to encrypt an object with SSE-KMS."""
    args = {"ServerSideEncryption": SSE_KMS}
    if kms_key_id:
        args["SSEKMSKeyId"] = kms_key_id
    return args


def _confirmed(response: dict[str, Any], sse: dict[str, str]) -> bool:
    """Whether the store says it encrypted what was asked to be encrypted.

    A store without SSE-KMS may ignore the request; trusting it would label
    plain text as encrypted.
    """
    return not sse or response.get("ServerSideEncryption") == SSE_KMS


def _not_encrypted() -> Precondition:
    msg = "the store did not confirm server-side encryption (SSE-KMS) of a package object"
    return Precondition(msg, "unsupported-operation", resource="store")


class StreamedArtifact:
    """One artifact uploaded as gzip through a multipart upload."""

    def __init__(
        self, client: Any, bucket: str, key: str, sse: Optional[dict[str, str]] = None
    ) -> None:
        """Open the multipart upload."""
        self.client, self.bucket, self.key = client, bucket, key
        sse = sse or {}
        response = client.create_multipart_upload(
            Bucket=bucket, Key=key, ContentType="application/gzip", **sse
        )
        self.upload_id = response["UploadId"]
        if not _confirmed(response, sse):
            client.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=self.upload_id)
            raise _not_encrypted()
        # wbits 31: a gzip container, which importers recognise.
        self.compressor = zlib.compressobj(1, zlib.DEFLATED, 31)
        self.raw_hash, self.sent_hash = hashlib.sha256(), hashlib.sha256()
        self.raw_size = self.sent_size = 0
        self.buffer = bytearray()
        self.parts: list[dict[str, Any]] = []
        # Uploading overlaps reading and compressing the next part.
        self.pool = ThreadPoolExecutor(max_workers=UPLOADS_IN_FLIGHT)
        self.pending: list[tuple[int, Future]] = []

    def write(self, chunk: bytes) -> None:
        """Add raw bytes."""
        if not chunk:
            return
        self.raw_hash.update(chunk)
        self.raw_size += len(chunk)
        self._push(self.compressor.compress(chunk))

    def _push(self, data: bytes) -> None:
        self.buffer += data
        while len(self.buffer) >= PART_SIZE:
            self._send(bytes(self.buffer[:PART_SIZE]))
            del self.buffer[:PART_SIZE]

    def _send(self, data: bytes) -> None:
        self.sent_hash.update(data)
        self.sent_size += len(data)
        number = len(self.parts) + len(self.pending) + 1
        # Wait for the oldest upload when the window is full: bounded memory,
        # and an upload error surfaces here rather than at the end.
        while len(self.pending) >= UPLOADS_IN_FLIGHT:
            self._collect_one()
        self.pending.append(
            (
                number,
                self.pool.submit(
                    self.client.upload_part,
                    Bucket=self.bucket,
                    Key=self.key,
                    UploadId=self.upload_id,
                    PartNumber=number,
                    Body=data,
                ),
            )
        )

    def _collect_one(self) -> None:
        number, future = self.pending.pop(0)
        self.parts.append({"PartNumber": number, "ETag": future.result()["ETag"]})

    def finish(self) -> dict[str, Any]:
        """Complete the upload; the artifact's index entry."""
        self._push(self.compressor.flush())
        if self.buffer or not (self.parts or self.pending):
            self._send(bytes(self.buffer))
            self.buffer.clear()
        while self.pending:
            self._collect_one()
        self.pool.shutdown()
        self.client.complete_multipart_upload(
            Bucket=self.bucket,
            Key=self.key,
            UploadId=self.upload_id,
            MultipartUpload={"Parts": self.parts},
        )
        return {
            "sizeBytes": self.sent_size,
            "sha256": self.sent_hash.hexdigest(),
            "format": "raw",
            "compression": "gzip",
            "uncompressedSizeBytes": self.raw_size,
            "uncompressedSha256": self.raw_hash.hexdigest(),
        }

    def abort(self) -> None:
        """Drop the parts sent so far."""
        for _, future in self.pending:
            future.cancel()
        self.pool.shutdown(wait=True)
        self.pending.clear()
        self.client.abort_multipart_upload(
            Bucket=self.bucket, Key=self.key, UploadId=self.upload_id
        )


class PackageWriter:
    """The objects of one revision under ``<infosystem-id>/<revision>/``."""

    def __init__(
        self,
        client: Any,
        bucket: str,
        infosystem_id: str,
        revision: str,
        sse: Optional[dict[str, str]] = None,
    ) -> None:
        """Start an empty revision; ``sse`` asks the store to encrypt every object."""
        self.client, self.bucket, self.sse = client, bucket, sse or {}
        self.revision = _checked("revision", revision, is_revision(revision))
        infosystem_id = _checked(
            "infosystem id", infosystem_id, bool(INFOSYSTEM_ID.match(str(infosystem_id)))
        )
        self.prefix = f"{infosystem_id}/{revision}/"
        self.artifacts: dict[str, dict[str, Any]] = {}

    def key(self, path: str) -> str:
        """The object key of a path in the package."""
        return self.prefix + _checked("artifact path", path, is_artifact_path(path))

    def stream(self, path: str) -> StreamedArtifact:
        """A streamed artifact at ``path``; ``add_streamed`` it when done."""
        return StreamedArtifact(self.client, self.bucket, self.key(path), self.sse)

    def add_streamed(self, path: str, entry: dict[str, Any]) -> None:
        """List a finished streamed artifact in the index."""
        self.artifacts[path] = entry

    def _put_raw(self, path: str, data: bytes, content_type: str) -> None:
        response = self.client.put_object(
            Bucket=self.bucket,
            Key=self.key(path),
            Body=data,
            ContentType=content_type,
            **self.sse,
        )
        if not _confirmed(response, self.sse):
            # Not left behind as plain text under an encrypted store's prefix.
            self.client.delete_object(Bucket=self.bucket, Key=self.key(path))
            raise _not_encrypted()

    def put(self, path: str, data: bytes, content_type: str) -> None:
        """A small artifact, uncompressed."""
        self._put_raw(path, data, content_type)
        # A single dict assignment: safe from parallel disks.
        self.artifacts[path] = {
            "sizeBytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "format": "raw",
            "compression": "none",
        }

    def put_json(self, path: str, value: Any) -> None:
        """A small JSON artifact."""
        self.put(path, json.dumps(value, indent=2, sort_keys=True).encode(), "application/json")

    def finish(
        self,
        manifest: dict[str, Any],
        capture: dict[str, Any],
        producer: dict[str, Any],
        tools: dict[str, Any],
        encryption: str,
        schema_path: Optional[str] = None,
    ) -> dict[str, Any]:
        """Write the manifest, representation information, index and BagIt list.

        Returns what the ``package-stored`` event reports.
        """
        self.put(
            "manifest.yaml",
            yaml.safe_dump(manifest, sort_keys=False).encode(),
            "application/yaml",
        )
        if schema_path:
            self.put(
                "representation-info/drim-schema-v1beta1.json",
                Path(schema_path).read_bytes(),
                "application/json",
            )
        self.put_json("representation-info/producer.json", producer)
        self.put_json("representation-info/tool-versions.json", tools)
        index = {
            "packageFormatVersion": PACKAGE_FORMAT_VERSION,
            "revision": self.revision,
            "infosystemId": manifest["metadata"]["id"],
            "manifestApiVersion": manifest["apiVersion"],
            "capture": capture,
            "encryption": {"mode": encryption},
            "artifacts": dict(sorted(self.artifacts.items())),
        }
        index_bytes = json.dumps(index, indent=2, sort_keys=False).encode()
        bagit = "".join(
            f"{entry['sha256']}  {path}\n" for path, entry in sorted(self.artifacts.items())
        ).encode()
        self._put_raw("manifest-sha256.txt", bagit, "text/plain")
        self._put_raw("index.json", index_bytes, "application/json")
        return {
            "revision": self.revision,
            "sizeBytes": sum(a["sizeBytes"] for a in self.artifacts.values())
            + len(index_bytes)
            + len(bagit),
            "indexChecksum": hashlib.sha256(index_bytes).hexdigest(),
            "packageFormatVersion": PACKAGE_FORMAT_VERSION,
            "index": index,
            "capture": capture,
        }


READ_BYTES = 4 * 1024 * 1024


def identity_problem(index: Any, infosystem_id: str, revision: str) -> Optional[str]:
    """Why an index is not the one of ``infosystem_id`` at ``revision``, if
    it is not: a byte-identical copy of another revision, or of another
    system's package, keeps its checksum but not its own name."""
    if not isinstance(index, dict):
        return "index.json is not an object"
    if index.get("infosystemId") != infosystem_id:
        return f"index.json is of infosystem {index.get('infosystemId')!r}, not {infosystem_id!r}"
    if index.get("revision") != revision:
        return f"index.json is of revision {index.get('revision')!r}, not {revision!r}"
    return None


def list_names(client: Any, bucket: str, prefix: str) -> list[str]:
    """The "directories" directly under ``prefix``."""
    found: list[str] = []
    token: Optional[str] = None
    while True:
        params: dict[str, Any] = {"Bucket": bucket, "Prefix": prefix, "Delimiter": "/"}
        if token:
            params["ContinuationToken"] = token
        page = client.list_objects_v2(**params)
        for entry in page.get("CommonPrefixes") or []:
            name = entry["Prefix"][len(prefix) :].strip("/")
            if name:
                found.append(name)
        if not page.get("IsTruncated"):
            break
        token = page.get("NextContinuationToken")
    return sorted(found)


def infosystems(client: Any, bucket: str) -> list[str]:
    """The infosystems a store holds packages of."""
    return [n for n in list_names(client, bucket, "") if INFOSYSTEM_ID.match(n)]


class PackageReader:
    """Reading back the objects of one infosystem's packages."""

    def __init__(self, client: Any, bucket: str, infosystem_id: str) -> None:
        """The packages under ``<infosystem-id>/``."""
        self.client, self.bucket = client, bucket
        infosystem_id = _checked(
            "infosystem id", infosystem_id, bool(INFOSYSTEM_ID.match(str(infosystem_id)))
        )
        self.root = f"{infosystem_id}/"

    def revisions(self) -> list[str]:
        """Revision names, oldest first (they are UTC timestamps)."""
        found: list[str] = []
        token: Optional[str] = None
        while True:
            params: dict[str, Any] = {
                "Bucket": self.bucket,
                "Prefix": self.root,
                "Delimiter": "/",
            }
            if token:
                params["ContinuationToken"] = token
            page = self.client.list_objects_v2(**params)
            for prefix in page.get("CommonPrefixes") or []:
                name = prefix["Prefix"][len(self.root) :].strip("/")
                if is_revision(name):
                    found.append(name)
            if not page.get("IsTruncated"):
                break
            token = page.get("NextContinuationToken")
        return sorted(found)

    def key(self, revision: str, path: str) -> str:
        """The object key of a path in a revision."""
        _checked("revision", revision, is_revision(revision))
        return f"{self.root}{revision}/{_checked('artifact path', path, is_artifact_path(path))}"

    def read(self, revision: str, path: str) -> bytes:
        """A small object, whole."""
        return self.client.get_object(Bucket=self.bucket, Key=self.key(revision, path))[
            "Body"
        ].read()

    def chunks(self, revision: str, path: str) -> Any:
        """A large object's bytes, streamed."""
        body = self.client.get_object(Bucket=self.bucket, Key=self.key(revision, path))["Body"]
        try:
            while True:
                chunk = body.read(READ_BYTES)
                if not chunk:
                    break
                yield chunk
        finally:
            body.close()

    def put(self, revision: str, path: str, data: bytes, content_type: str) -> None:
        """Write one object beside a revision's artifacts (never into its index)."""
        self.client.put_object(
            Bucket=self.bucket,
            Key=self.key(revision, path),
            Body=data,
            ContentType=content_type,
        )
