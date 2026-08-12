import random

from lsm.bloom import BloomFilter


def test_no_false_negatives():
    keys = [f"key-{i}".encode() for i in range(2000)]
    bloom = BloomFilter.create(len(keys), false_positive_rate=0.01)
    for key in keys:
        bloom.add(key)
    for key in keys:
        assert key in bloom


def test_false_positive_rate_is_close_to_target():
    random.seed(7)
    keys = [f"present-{i}".encode() for i in range(5000)]
    bloom = BloomFilter.create(len(keys), false_positive_rate=0.01)
    for key in keys:
        bloom.add(key)

    absent = [f"absent-{i}".encode() for i in range(20000)]
    false_positives = sum(1 for key in absent if key in bloom)
    rate = false_positives / len(absent)
    # Generous bound: a real run should land close to 1%; allow up to 3x.
    assert rate < 0.03


def test_serialization_round_trip():
    bloom = BloomFilter.create(100, false_positive_rate=0.01)
    for i in range(100):
        bloom.add(f"k{i}".encode())

    restored, consumed = BloomFilter.from_bytes(bloom.to_bytes())
    assert consumed == len(bloom.to_bytes())
    for i in range(100):
        assert f"k{i}".encode() in restored
    assert restored.num_bits == bloom.num_bits
    assert restored.num_hashes == bloom.num_hashes


def test_empty_filter_rejects_everything_probabilistically():
    bloom = BloomFilter.create(1)
    assert b"anything" not in bloom
