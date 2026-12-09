"""SBOM advisory matcher (current build).

Every advisory seen during training gets a row holding the lowest and the
highest version that were observed to match, written as full-width numbers.  A
query matches when its version falls inside that remembered span.
"""

from __future__ import annotations

import struct

_MAGIC = b"SB0"
_RECORD = "<HII"


def fit(samples):
    if not samples:
        raise ValueError("samples are required")
    spans = {}
    for item in samples:
        if not int(item["label"]):
            continue
        advisory = int(item["advisory"])
        version = int(item["version"])
        cell = spans.get(advisory)
        if cell is None:
            spans[advisory] = [version, version]
        else:
            if version < cell[0]:
                cell[0] = version
            if version > cell[1]:
                cell[1] = version
    rows = [(advisory, spans[advisory][0], spans[advisory][1]) for advisory in sorted(spans)]
    return {"rows": rows}


def score(model, queries):
    spans = {row[0]: (row[1], row[2]) for row in model["rows"]}
    out = []
    for query in queries:
        span = spans.get(int(query["advisory"]))
        if span is None:
            out.append(0)
            continue
        version = int(query["version"])
        out.append(1 if span[0] <= version <= span[1] else 0)
    return out


def serialize(model):
    body = bytearray()
    for advisory, low, high in model["rows"]:
        body.extend(struct.pack(_RECORD, advisory & 0xFFFF, low & 0xFFFFFFFF, high & 0xFFFFFFFF))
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