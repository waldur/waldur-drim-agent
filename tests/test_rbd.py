import gzip
import hashlib
import io
import struct
import threading

import pytest

from waldur_drim_agent import package, rbddiff
from waldur_drim_agent.cloud import RbdReader

MiB = 1024 * 1024
VOL = "11111111-1111-4111-8111-111111111111"
SNAP = "aaaaaaa1-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


def diff_stream(size, extents, from_snap=None, end=True):
    """An rbd diff v1 stream: extents are (offset, data) or (offset, length) for zeros."""
    out = bytearray(rbddiff.HEADER)
    if from_snap:
        out += b"f" + struct.pack("<I", len(from_snap)) + from_snap
    out += b"t" + struct.pack("<I", 4) + b"snap"
    out += b"s" + struct.pack("<Q", size)
    for offset, data in extents:
        if isinstance(data, int):
            out += b"z" + struct.pack("<QQ", offset, data)
        else:
            out += b"w" + struct.pack("<QQ", offset, len(data)) + data
    if end:
        out += b"e"
    return bytes(out)


def raw_of(size, extents):
    raw = bytearray(size)
    for offset, data in extents:
        if not isinstance(data, int):
            raw[offset : offset + len(data)] = data
    return bytes(raw)


def test_a_diff_from_zero_rebuilds_the_raw_disk_exactly():
    size = 10 * MiB + 123
    extents = [
        (0, b"boot" * 1000),
        (3 * MiB, 64),
        (5 * MiB, b"\x01" * (5 * MiB)),
        (10 * MiB + 100, b"tail"),
    ]
    raw = b"".join(rbddiff.raw_chunks(io.BytesIO(diff_stream(size, extents))))
    assert len(raw) == size
    assert hashlib.sha256(raw).digest() == hashlib.sha256(raw_of(size, extents)).digest()


def test_an_empty_disk_is_all_zeros():
    raw = b"".join(rbddiff.raw_chunks(io.BytesIO(diff_stream(9 * MiB, []))))
    assert raw == bytes(9 * MiB)


@pytest.mark.parametrize(
    ("stream", "message"),
    [
        (b"rbd diff v2\n", "not an rbd diff v1"),
        (diff_stream(MiB, [(0, b"x")], from_snap=b"base"), "not a full disk"),
        (diff_stream(MiB, [(100, b"x"), (50, b"y")]), "comes after"),
        (diff_stream(MiB, [(0, b"x")], end=False), "ended"),
        (diff_stream(MiB, [(0, b"x" * 10)])[:-6], "ended"),
        (diff_stream(10, [(8, b"xyz")]), "past the image size"),
    ],
)
def test_a_broken_stream_is_refused(stream, message):
    with pytest.raises(rbddiff.DiffFormatError, match=message):
        b"".join(rbddiff.raw_chunks(io.BytesIO(stream)))


class Process:
    def __init__(self, stdout, code=0, stderr=b""):
        self.stdout, self.stderr, self.code = io.BytesIO(stdout), io.BytesIO(stderr), code
        self.killed = False

    def wait(self):
        return self.code

    def kill(self):
        self.killed = True


def test_the_reader_runs_export_diff_and_yields_raw():
    extents = [(MiB, b"data" * 256)]
    calls = []

    def popen(argv, **kw):
        calls.append(argv)
        return Process(diff_stream(4 * MiB, extents))

    reader = RbdReader("volumes", ["ssh", "ctrl", "rbd --id drim"], popen=popen)
    raw = b"".join(reader.chunks(VOL, SNAP))
    assert calls == [
        [
            "ssh",
            "ctrl",
            "rbd --id drim",
            "export-diff",
            "--no-progress",
            f"volumes/volume-{VOL}@snapshot-{SNAP}",
            "-",
        ]
    ]
    assert raw == raw_of(4 * MiB, extents)


def test_export_mode_passes_the_bytes_through():
    reader = RbdReader(
        "volumes", ["rbd"], mode="export", popen=lambda argv, **kw: Process(b"raw" * 10)
    )
    assert reader.argv(VOL, SNAP)[1] == "export"
    assert b"".join(reader.chunks(VOL, SNAP)) == b"raw" * 10


def test_a_failing_rbd_is_an_error_with_its_message():
    reader = RbdReader(
        "volumes",
        ["rbd"],
        mode="export",
        popen=lambda argv, **kw: Process(b"", code=2, stderr=b"rbd: error opening image"),
    )
    with pytest.raises(RuntimeError, match="error opening image"):
        b"".join(reader.chunks(VOL, SNAP))


class SlowS3:
    """Records when parts arrive; uploads run on other threads."""

    def __init__(self, fail_part=None):
        self.parts, self.lock = {}, threading.Lock()
        self.fail_part = fail_part
        self.completed = None
        self.aborted = False
        self.threads = set()

    def create_multipart_upload(self, **kw):
        return {"UploadId": "u"}

    def upload_part(self, Bucket, Key, UploadId, PartNumber, Body):
        self.threads.add(threading.get_ident())
        if PartNumber == self.fail_part:
            raise OSError("store went away")
        with self.lock:
            self.parts[PartNumber] = Body
        return {"ETag": f"e{PartNumber}"}

    def complete_multipart_upload(self, Bucket, Key, UploadId, MultipartUpload):
        self.completed = MultipartUpload["Parts"]

    def abort_multipart_upload(self, **kw):
        self.aborted = True


def test_parts_upload_in_the_background_and_complete_in_order(monkeypatch):
    monkeypatch.setattr(package, "PART_SIZE", 64 * 1024)
    s3 = SlowS3()
    stream = package.StreamedArtifact(s3, "b", "k")
    data = __import__("random").Random(3).randbytes(1024 * 1024)
    stream.write(data)
    entry = stream.finish()
    assert [p["PartNumber"] for p in s3.completed] == list(range(1, len(s3.completed) + 1))
    assert [p["ETag"] for p in s3.completed] == [f"e{n}" for n in range(1, len(s3.completed) + 1)]
    sent = b"".join(s3.parts[n] for n in sorted(s3.parts))
    assert gzip.decompress(sent) == data
    assert entry["sha256"] == hashlib.sha256(sent).hexdigest()
    assert threading.get_ident() not in s3.threads


def test_a_failed_part_stops_the_stream(monkeypatch):
    monkeypatch.setattr(package, "PART_SIZE", 64 * 1024)
    s3 = SlowS3(fail_part=2)
    stream = package.StreamedArtifact(s3, "b", "k")
    with pytest.raises(OSError, match="store went away"):
        stream.write(__import__("random").Random(4).randbytes(1024 * 1024))
        stream.finish()
    stream.abort()
    assert s3.aborted
    assert s3.completed is None
