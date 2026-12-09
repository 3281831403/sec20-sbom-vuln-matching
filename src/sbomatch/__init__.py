"""SBOM advisory matcher.

Every advisory seen during training gets a row holding the lowest and the
highest version that were observed to match.  A query matches when its
version falls inside that remembered span.

Rows are stored positionally: the row at index ``i`` describes advisory
``i``, so the advisory id itself costs nothing on the wire.  Each row is
two unsigned 16-bit bounds (versions stay well under 65536), four bytes
per advisory.  Advisories without any positive sample are encoded as the
empty span ``(1, 0)``, which no version can satisfy.
"""

from __future__ import annotations

import struct

_MAGIC = b"SB0"
_RECORD = "<HH"
_EMPTY = (1, 0)


def fit(samples):
    if not samples:
        raise ValueError("samples are required")
    spans = {}
    top = -1
    for item in samples:
        advisory = int(item["advisory"])
        if advisory < 0:
            continue
        if advisory > top:
            top = advisory
        if not int(item["label"]):
            continue
        version = int(item["version"])
        cell = spans.get(advisory)
        if cell is None:
            spans[advisory] = [version, version]
        else:
            if version < cell[0]:
                cell[0] = version
            if version > cell[1]:
                cell[1] = version
    rows = []
    for advisory in range(top + 1):
        cell = spans.get(advisory)
        rows.append((cell[0], cell[1]) if cell is not None else _EMPTY)
    return {"rows": rows}


def score(model, queries):
    rows = model["rows"]
    out = []
    for query in queries:
        advisory = int(query["advisory"])
        if 0 <= advisory < len(rows):
            low, high = rows[advisory]
            version = int(query["version"])
            out.append(1 if low <= version <= high else 0)
        else:
            out.append(0)
    return out


def serialize(model):
    body = bytearray()
    for low, high in model["rows"]:
        body.extend(struct.pack(_RECORD, low & 0xFFFF, high & 0xFFFF))
    return _MAGIC + struct.pack("<I", len(model["rows"])) + bytes(body)


def deserialize(data):
    head = len(_MAGIC) + 4
    size = struct.calcsize(_RECORD)
    if len(data) < head or not data.startswith(_MAGIC):
        raise ValueError("bad snapshot")
    total = struct.unpack("<I", data[len(_MAGIC):head])[0]
    body = data[head:]
    if len(body) != total * size:
        raise ValueError("truncated snapshot")
    rows = [struct.unpack(_RECORD, body[i:i + size]) for i in range(0, len(body), size)]
    return {"rows": rows}
