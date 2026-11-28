"""An ``rbd export-diff`` stream, read back as the raw disk it describes.

``rbd export-diff`` with no ``--from-snap`` writes only a snapshot's
allocated extents, so it moves a fraction of what ``rbd export`` does (a
10 GiB Rocky 9 volume: 1.6 GB instead of 10.7 GB). The package still holds
the raw disk: the zeros between extents are filled in here, next to the
store, so the artifact is byte-identical to ``rbd export`` of the same
snapshot and a restore needs nothing Ceph-specific.

The stream (Ceph's "rbd diff v1") is a header and records::

    "rbd diff v1\\n"
    'f' <le32 len> <name>        from-snapshot (absent from zero)
    't' <le32 len> <name>        to-snapshot
    's' <le64 size>              image size
    'w' <le64 off> <le64 len> <data>   data at offset
    'z' <le64 off> <le64 len>          zeros at offset
    'e'                          end

Extents come in increasing offset order; one going backwards cannot be
written to a stream and is an error.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator
from typing import BinaryIO

HEADER = b"rbd diff v1\n"
CHUNK = 4 * 1024 * 1024
_ZEROS = bytes(CHUNK)


class DiffFormatError(ValueError):
    """The stream is not a complete rbd diff v1 from zero."""


def _read(source: BinaryIO, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = source.read(size - len(data))
        if not chunk:
            msg = f"the diff stream ended {size - len(data)} bytes early"
            raise DiffFormatError(msg)
        data += chunk
    return bytes(data)


def _zeros(count: int) -> Iterator[bytes]:
    while count > 0:
        step = min(count, CHUNK)
        yield _ZEROS[:step]
        count -= step


def raw_chunks(source: BinaryIO) -> Iterator[bytes]:
    """The raw disk, in chunks, from an export-diff stream from zero."""
    if _read(source, len(HEADER)) != HEADER:
        msg = "not an rbd diff v1 stream"
        raise DiffFormatError(msg)
    size = None
    position = 0
    while True:
        tag = _read(source, 1)
        if tag == b"e":
            break
        if tag in (b"f", b"t"):
            (length,) = struct.unpack("<I", _read(source, 4))
            name = _read(source, length)
            if tag == b"f":
                msg = f"a diff from snapshot {name.decode(errors='replace')} is not a full disk"
                raise DiffFormatError(msg)
        elif tag == b"s":
            (size,) = struct.unpack("<Q", _read(source, 8))
        elif tag in (b"w", b"z"):
            offset, length = struct.unpack("<QQ", _read(source, 16))
            if offset < position:
                msg = f"an extent at {offset} comes after {position}"
                raise DiffFormatError(msg)
            yield from _zeros(offset - position)
            if tag == b"w":
                remaining = length
                while remaining:
                    chunk = source.read(min(remaining, CHUNK))
                    if not chunk:
                        msg = "the diff stream ended inside an extent"
                        raise DiffFormatError(msg)
                    remaining -= len(chunk)
                    yield chunk
            else:
                yield from _zeros(length)
            position = offset + length
        else:
            msg = f"unknown record {tag!r} at {position}"
            raise DiffFormatError(msg)
    if size is None:
        msg = "the diff stream gave no image size"
        raise DiffFormatError(msg)
    if position > size:
        msg = f"extents run to {position}, past the image size {size}"
        raise DiffFormatError(msg)
    yield from _zeros(size - position)
