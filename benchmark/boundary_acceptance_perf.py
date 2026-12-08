"""Throughput gate for the SS-261208-B03 boundary acceptance.

Measures the healthy group of the containerless union/enum scenario through
the existing bare-record entry (``fastavro.schemaless_reader``, the Cython
implementation) and, for reference, the pure-Python entry.

The hardening adds a writer-index domain check at the union and enum index
boundaries. The acceptance criterion is that the healthy-group throughput
stays at or above 90% of the pre-hardening bare-record entry.

To produce the before/after ratio on the same machine, measure the baseline
with the unpatched extension first (for example by checking out the baseline
commit in a separate worktree with its built extension) and pass its best
records/s with ``--baseline-rps``; the script exits non-zero when the current
best throughput drops below 90% of it::

    python benchmark/boundary_acceptance_perf.py --baseline-rps 203403

Without ``--baseline-rps`` the script only reports the measured throughput.
"""

import argparse
import statistics
import time
from io import BytesIO

import fastavro
from fastavro import _read_py


WRITER_SCHEMA = {
    "type": "record",
    "name": "Envelope",
    "fields": [
        {
            "name": "payload",
            "type": [
                "null",
                {
                    "type": "enum",
                    "name": "LegacyStatus",
                    "symbols": ["ACTIVE", "PENDING", "RETIRED_LEGACY"],
                },
            ],
        }
    ],
}

READER_SCHEMA = {
    "type": "record",
    "name": "Envelope",
    "fields": [
        {
            "name": "payload",
            "type": [
                "null",
                {
                    "type": "enum",
                    "name": "LegacyStatus",
                    "symbols": ["ACTIVE", "PENDING"],
                    "default": "PENDING",
                },
            ],
        }
    ],
}


def zigzag_varint(value):
    if value >= 0:
        unsigned = (value << 1) & 0xFFFFFFFFFFFFFFFF
    else:
        unsigned = ((-value) << 1) - 1
    encoded = bytearray()
    while True:
        byte = unsigned & 0x7F
        unsigned >>= 7
        if unsigned:
            encoded.append(byte | 0x80)
        else:
            encoded.append(byte)
            break
    return bytes(encoded)


# Healthy group: null, known symbols preserved, legal retired symbol -> default.
HEALTHY_BLOBS = [
    b"\x00",
    zigzag_varint(1) + zigzag_varint(0),
    zigzag_varint(1) + zigzag_varint(1),
    zigzag_varint(1) + zigzag_varint(2),
]


def measure(reader, blob_stream, record_count, rounds):
    """Return per-round seconds and records/s for best/median rounds."""
    durations = []
    for _ in range(rounds):
        bio = BytesIO(blob_stream)
        start = time.perf_counter()
        for _ in range(record_count):
            reader(bio, WRITER_SCHEMA, READER_SCHEMA)
        durations.append(time.perf_counter() - start)
    best = min(durations)
    median = statistics.median(durations)
    return {
        "best_seconds": best,
        "median_seconds": median,
        "best_rps": record_count / best,
        "median_rps": record_count / median,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--records", type=int, default=20_000)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument(
        "--baseline-rps",
        type=float,
        default=None,
        help="pre-hardening best records/s for the same workload",
    )
    parser.add_argument(
        "--min-ratio",
        type=float,
        default=0.90,
        help="minimum current/baseline throughput ratio (default 0.90)",
    )
    args = parser.parse_args()

    blob_stream = b"".join(
        HEALTHY_BLOBS[index % len(HEALTHY_BLOBS)]
        for index in range(args.records)
    )

    cython_result = measure(
        fastavro.schemaless_reader, blob_stream, args.records, args.rounds
    )
    python_result = measure(
        _read_py.schemaless_reader,
        blob_stream,
        min(args.records, 2_000),
        max(1, args.rounds // 2),
    )

    c_module = getattr(fastavro._read, "CYTHON_MODULE", None)
    print(f"fastavro {fastavro.__version__} (CYTHON_MODULE={c_module})")
    print(
        f"healthy group: {args.records} records x {args.rounds} rounds, "
        f"{len(HEALTHY_BLOBS)} fixed record shapes"
    )
    print(
        "cython entry  "
        f"best={cython_result['best_rps']:,.0f} rec/s "
        f"median={cython_result['median_rps']:,.0f} rec/s "
        f"(best {cython_result['best_seconds']:.4f}s)"
    )
    print(
        "python entry  "
        f"best={python_result['best_rps']:,.0f} rec/s "
        f"median={python_result['median_rps']:,.0f} rec/s"
    )

    if args.baseline_rps is not None:
        ratio = cython_result["best_rps"] / args.baseline_rps
        threshold = args.min_ratio * args.baseline_rps
        print(
            f"baseline={args.baseline_rps:,.0f} rec/s -> "
            f"ratio={ratio:.3f} (gate >= {args.min_ratio:.2f}, "
            f"threshold {threshold:,.0f} rec/s)"
        )
        if ratio < args.min_ratio:
            print("PERF GATE FAILED")
            raise SystemExit(1)
        print("PERF GATE PASSED")


if __name__ == "__main__":
    main()
