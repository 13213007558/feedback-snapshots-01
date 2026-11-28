"""Test diskcache.core.EncryptedDisk."""

import io
import os
import shutil
import sqlite3

import pytest

import diskcache as dc


@pytest.fixture
def cache():
    with dc.Cache(
        disk=dc.EncryptedDisk,
        disk_encryption_key=b'secret-key-1',
        disk_min_file_size=64,
    ) as cache:
        yield cache
    shutil.rmtree(cache.directory, ignore_errors=True)


def db_value(cache, key):
    row = cache._sql(
        'SELECT value, mode, filename FROM Cache WHERE key = ?', (key,)
    ).fetchone()
    return row


def test_key_required():
    with pytest.raises(ValueError, match='encryption key is required'):
        dc.EncryptedDisk('unused-directory')


def test_key_never_persisted(cache):
    rows = cache._sql('SELECT key FROM Settings').fetchall()
    assert 'disk_encryption_key' not in {key for (key,) in rows}


def test_database_sink_encrypted(cache):
    plaintext = b'small-db-value'
    assert cache.set('db-key', plaintext)
    value, mode, filename = db_value(cache, 'db-key')
    assert filename is None
    raw = bytes(value)
    assert raw.startswith(dc.EncryptedDisk.MAGIC)
    assert plaintext not in raw
    assert cache.get('db-key') == plaintext


def test_file_sink_encrypted(cache):
    plaintext = b'large-file-value' * 100
    assert cache.set('file-key', plaintext)
    value, mode, filename = db_value(cache, 'file-key')
    assert value is None
    full_path = os.path.join(cache.directory, filename)
    with open(full_path, 'rb') as reader:
        raw = reader.read()
    assert raw.startswith(dc.EncryptedDisk.MAGIC)
    assert plaintext not in raw
    assert cache.get('file-key') == plaintext


def test_round_trip_modes(cache):
    cache['int'] = 42
    cache['float'] = 1.5
    cache['str-raw'] = 'abc'
    cache['str-file'] = 'xyz' * 100
    cache['pickle-db'] = {'a': [1, 2, 3]}
    cache['pickle-file'] = {'b': 'z' * 100}
    assert cache['int'] == 42
    assert cache['float'] == 1.5
    assert cache['str-raw'] == 'abc'
    assert cache['str-file'] == 'xyz' * 100
    assert cache['pickle-db'] == {'a': [1, 2, 3]}
    assert cache['pickle-file'] == {'b': 'z' * 100}


def test_streaming_store_and_fetch(cache):
    plaintext = os.urandom(2**16)
    assert cache.set('stream', io.BytesIO(plaintext), read=True)
    with cache.get('stream', read=True) as reader:
        first = reader.read(10)
        rest = reader.read()
    assert first + rest == plaintext


def test_streaming_read_survives_key_revocation(cache):
    plaintext = b'in-flight-value' * 100
    cache['flight'] = plaintext
    old_key_id = cache._disk.current_key_id

    reader = cache.get('flight', read=True)
    head = reader.read(7)

    cache._disk.rotate_key(b'secret-key-2')
    cache._disk.revoke_key(old_key_id)

    # In-flight reader captured the key at open and still reads.
    assert head + reader.read() == plaintext
    reader.close()

    # The next read after revocation fails deterministically.
    with pytest.raises(dc.UnknownKeyError):
        cache.get('flight')
    with pytest.raises(dc.UnknownKeyError):
        cache.get('flight', read=True)


def test_rotate_key_keeps_old_values_readable(cache):
    cache['before'] = b'old-value'
    old_key_id = cache._disk.current_key_id
    cache._disk.rotate_key(b'secret-key-2')
    assert cache._disk.current_key_id != old_key_id
    assert cache['before'] == b'old-value'

    cache['after'] = b'new-value'
    value, _, _ = db_value(cache, 'after')
    assert bytes(value)[4:12] == cache._disk.current_key_id
    assert cache['before'] == b'old-value'
    assert cache['after'] == b'new-value'


def test_revoke_current_key_rejected(cache):
    with pytest.raises(ValueError, match='current'):
        cache._disk.revoke_key(cache._disk.current_key_id)
    with pytest.raises(KeyError):
        cache._disk.revoke_key(b'\x00' * 8)


def test_unknown_key_error_on_fresh_instance(cache):
    cache['greeting'] = b'hello'
    directory = cache.directory
    cache.close()

    other = dc.Cache(
        directory,
        disk=dc.EncryptedDisk,
        disk_encryption_key=b'wrong-key',
        disk_min_file_size=64,
    )
    try:
        with pytest.raises(dc.UnknownKeyError):
            other.get('greeting')
    finally:
        other.close()


def test_integrity_check_detects_corruption(cache):
    plaintext = b'integrity-value' * 100
    cache['corrupt'] = plaintext
    _, _, filename = db_value(cache, 'corrupt')
    full_path = os.path.join(cache.directory, filename)
    with open(full_path, 'r+b') as writer:
        writer.seek(40)
        byte = writer.read(1)
        writer.seek(40)
        writer.write(bytes([byte[0] ^ 0xFF]))
    with pytest.raises(ValueError, match='integrity'):
        cache.get('corrupt')
    with pytest.raises(ValueError, match='integrity'):
        with cache.get('corrupt', read=True) as reader:
            reader.read()


def test_write_retry_is_deterministic(tmp_path, monkeypatch):
    disk = dc.EncryptedDisk(
        str(tmp_path), encryption_key=b'secret-key', min_file_size=0
    )
    real_open = open
    attempts = []

    def flaky_open(path, mode='r', *args, **kwargs):
        if str(path).endswith('.val') and 'x' in mode and not attempts:
            attempts.append(path)
            raise OSError('simulated directory race')
        return real_open(path, mode, *args, **kwargs)

    monkeypatch.setattr('builtins.open', flaky_open)
    plaintext = b'retry-value' * 100
    size, mode, filename, _ = disk.store(plaintext, read=False, key='key')
    assert len(attempts) == 1
    assert disk.fetch(mode, filename, None, False) == plaintext

    # A repeated store of the same value re-encrypts deterministically in
    # structure: same key id, same overhead, decrypts to the same value.
    again = disk.store(plaintext, read=False, key='key')
    assert again[0] == size
    assert disk.fetch(again[1], again[2], None, False) == plaintext
