"""Public acceptance tests for sec20-sbom-vuln-matching."""

from __future__ import annotations

import random

from sbomatch import deserialize, fit, score, serialize

QUALITY_MIN = 0.85
SIZE_MAX = 2048

VMAX = 2000
SPAN = 800


def _lows(advisories):
    return [(advisory * 37) % (VMAX - SPAN) for advisory in range(advisories)]


def _truth(lows, advisory, version):
    return 1 if lows[advisory] <= version < lows[advisory] + SPAN else 0


def make_workload(seed, advisories=300, count=18000, probes=400, noise=0.0, shuffle=False):
    rng = random.Random(seed)
    lows = _lows(advisories)
    samples = []
    for _ in range(count):
        advisory = rng.randrange(advisories)
        version = rng.randrange(VMAX)
        label = _truth(lows, advisory, version)
        if noise and rng.random() < noise:
            label = 1 - label
        samples.append({"advisory": advisory, "version": version, "label": label})
    queries = []
    truth = []
    for _ in range(probes):
        advisory = rng.randrange(advisories)
        version = rng.randrange(VMAX)
        queries.append({"advisory": advisory, "version": version})
        truth.append(_truth(lows, advisory, version))
    if shuffle:
        rng.shuffle(samples)
        order = list(range(probes))
        rng.shuffle(order)
        queries = [queries[index] for index in order]
        truth = [truth[index] for index in order]
    return {"samples": samples, "queries": queries, "truth": truth}


def quality_of(preds, truth):
    tp = fp = fn = 0
    for pred, actual in zip(preds, truth):
        if int(pred) and int(actual):
            tp += 1
        elif int(pred):
            fp += 1
        elif int(actual):
            fn += 1
    if tp == 0:
        return 0.0
    return (2.0 * tp) / (2.0 * tp + fp + fn)


def check_output(preds, queries):
    assert isinstance(preds, list)
    assert len(preds) == len(queries)
    for value in preds:
        assert isinstance(value, int) and not isinstance(value, bool)
        assert value in (0, 1)


def measure(seed, **options):
    workload = make_workload(seed, **options)
    payload = serialize(fit(workload["samples"]))
    preds = score(deserialize(payload), workload["queries"])
    check_output(preds, workload["queries"])
    return quality_of(preds, workload["truth"]), len(payload), payload


def assert_balanced(seed, **options):
    quality, size, _ = measure(seed, **options)
    assert quality >= QUALITY_MIN, "quality %.4f below %s" % (quality, QUALITY_MIN)
    assert size <= SIZE_MAX, "size %s above %s" % (size, SIZE_MAX)


CASES = {
    "many_advisories": dict(seed=291, advisories=300, count=18000, probes=400),
    "more_advisories": dict(seed=392, advisories=420, count=25200, probes=400),
    "dense_matches": dict(seed=493, advisories=260, count=15600, probes=400),
    "rebuild": dict(seed=594, advisories=340, count=20400, probes=400),
    "shuffled_rows": dict(seed=695, advisories=380, count=22800, probes=400, shuffle=True),
}


def test_many_advisories():
    assert_balanced(**CASES["many_advisories"])


def test_more_advisories():
    assert_balanced(**CASES["more_advisories"])


def test_dense_matches():
    assert_balanced(**CASES["dense_matches"])


def test_rebuild_is_deterministic():
    first = measure(**CASES["rebuild"])
    second = measure(**CASES["rebuild"])
    assert first[0] == second[0]
    assert first[1] == second[1]
    assert first[2] == second[2]
    assert_balanced(**CASES["rebuild"])


def test_shuffled_rows():
    assert_balanced(**CASES["shuffled_rows"])