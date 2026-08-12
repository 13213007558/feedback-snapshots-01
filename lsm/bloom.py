"""A from-scratch Bloom filter used to skip SSTables that cannot contain a key.

Sized from a target false-positive rate using the standard formulas:

    m = -(n * ln(p)) / (ln(2)^2)      -- bits needed
    k = (m / n) * ln(2)               -- optimal hash-function count

Rather than computing k independent hash functions, this uses the
Kirsch-Mitzenmacher trick: two independent 64-bit hashes (derived from a
single blake2b digest) are combined as h_i(x) = h1(x) + i*h2(x), which is
provably as good as k independent hashes for this purpose and much cheaper
than actually running k different hash algorithms.
"""

from __future__ import annotations

import hashlib
import math
import struct
from dataclasses import dataclass


def _double_hash(key: bytes) -> tuple[int, int]:
    digest = hashlib.blake2b(key, digest_size=16).digest()
    h1, h2 = struct.unpack(">QQ", digest)
    return h1, h2


@dataclass
class BloomFilter:
    num_bits: int
    num_hashes: int
    bits: bytearray

    @classmethod
    def create(cls, expected_entries: int, false_positive_rate: float = 0.01) -> "BloomFilter":
        expected_entries = max(1, expected_entries)
        num_bits = max(
            8,
            math.ceil(-(expected_entries * math.log(false_positive_rate)) / (math.log(2) ** 2)),
        )
        num_hashes = max(1, round((num_bits / expected_entries) * math.log(2)))
        return cls(num_bits=num_bits, num_hashes=num_hashes, bits=bytearray((num_bits + 7) // 8))

    def add(self, key: bytes) -> None:
        h1, h2 = _double_hash(key)
        for i in range(self.num_hashes):
            bit = (h1 + i * h2) % self.num_bits
            self.bits[bit // 8] |= 1 << (bit % 8)

    def __contains__(self, key: bytes) -> bool:
        h1, h2 = _double_hash(key)
        for i in range(self.num_hashes):
            bit = (h1 + i * h2) % self.num_bits
            if not (self.bits[bit // 8] & (1 << (bit % 8))):
                return False
        return True

    def to_bytes(self) -> bytes:
        header = struct.pack(">III", self.num_bits, self.num_hashes, len(self.bits))
        return header + bytes(self.bits)

    @classmethod
    def from_bytes(cls, data: bytes) -> tuple["BloomFilter", int]:
        num_bits, num_hashes, num_bytes = struct.unpack(">III", data[:12])
        bits = bytearray(data[12 : 12 + num_bytes])
        consumed = 12 + num_bytes
        return cls(num_bits=num_bits, num_hashes=num_hashes, bits=bits), consumed
