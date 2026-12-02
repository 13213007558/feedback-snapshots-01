import pytest

from msgpack import fallback
from msgpack.exceptions import MapKeyError
from msgpack.fallback import Packer

pytestmark = pytest.mark.skipif(
    fallback.__file__ is None,
    reason="map_key_policy is implemented by the pure Python unpacker only",
)

U = fallback.Unpacker


def map_pairs(items):
    p = Packer()
    out = p.pack_map_header(len(items))
    for k, v in items:
        out += p.pack(k) + p.pack(v)
    return out


def unpack_in_chunks(data, cut, **kw):
    u = U(read_size=1, **kw)
    u.feed(data[:cut])
    try:
        u.unpack()
    except fallback.OutOfData:
        pass
    u.feed(data[cut:])
    return u.unpack()


def test_duplicate_canonical_field_rejected():
    data = map_pairs([("role", 1), ("role", 2)])
    for hook in (None, list):
        kw = {"object_pairs_hook": hook} if hook else {}
        u = U(map_key_policy={"role": 1}, read_size=1, **kw)
        u.feed(data)
        with pytest.raises(MapKeyError) as err:
            u.unpack()
        assert err.value.position == 7
        assert err.value.canonical == "role"


def test_text_and_binary_spellings_share_canonical_field():
    data = map_pairs([("role", 1), (b"role", 2)])
    u = U(map_key_policy={"role": 1}, read_size=1)
    u.feed(data)
    with pytest.raises(MapKeyError) as err:
        u.unpack()
    assert err.value.position == 7
    assert err.value.key == b"role"


def test_same_name_in_distinct_nested_maps_is_allowed():
    u = U(map_key_policy={"role": 1, "meta": 1}, read_size=1)
    u.feed(map_pairs([("meta", {"role": 1}), ("role", 2)]))
    assert u.unpack() == {"meta": {"role": 1}, "role": 2}


def test_same_name_twice_inside_one_nested_map_is_rejected():
    nested = map_pairs([("role", 1), ("role", 2)])
    # Build the outer pair bytes directly: a dict literal would collapse
    # the duplicate nested pair before the existing encoder sees it.
    p = Packer()
    data = p.pack_map_header(2) + p.pack("meta") + nested + p.pack("role") + p.pack(3)
    u = U(map_key_policy={"role": 1, "meta": 1}, read_size=1)
    u.feed(data)
    with pytest.raises(MapKeyError) as err:
        u.unpack()
    assert err.value.position == 13


def test_chunk_retry_never_accepts_duplicate():
    data = map_pairs([("role", 1), ("role", 2)])
    for cut in range(2, len(data)):
        with pytest.raises(MapKeyError):
            unpack_in_chunks(data, cut, map_key_policy={"role": 1})


def test_chunk_retry_accepts_legal_control_map():
    data = map_pairs([("role", 1), ("scope", 2), ("meta", 3)])
    for cut in range(2, len(data)):
        assert unpack_in_chunks(data, cut, map_key_policy={"role": 1, "scope": 1, "meta": 1}) == {
            "role": 1,
            "scope": 2,
            "meta": 3,
        }


def test_partial_header_skip_and_next_record():
    control = map_pairs([("role", "admin"), ("extra", {"x": 1}), ("scope", "read")])
    nxt = map_pairs([("next", 1)])
    u = U(map_key_policy={"role": 1, "scope": 1, "extra": 1, "next": 1}, read_size=1)
    u.feed(control + nxt)
    assert u.read_map_header() == 3
    assert u.unpack() == "role"
    assert u.unpack() == "admin"
    # Unseen field: skip its key then its value.
    assert u.skip() is None
    assert u.skip() is None
    assert u.tell() == 22
    assert u.unpack() == "scope"
    assert u.unpack() == "read"
    assert u.tell() == 33
    assert u.unpack() == {"next": 1}


def test_partial_header_denies_unseen_field():
    data = map_pairs([("role", 1), ("forbidden", 2)])
    u = U(map_key_policy={"role": 1}, read_size=1)
    u.feed(data)
    assert u.read_map_header() == 2
    assert u.unpack() == "role" and u.unpack() == 1
    with pytest.raises(MapKeyError) as err:
        u.skip()
    assert err.value.position == 14
    # Nothing after the rejected key was consumed.
    assert u.tell() == 7


def test_partial_header_rejects_duplicate_on_skip_and_read():
    data = map_pairs([("role", 1), ("role", 2)])
    for action in ("skip", "unpack"):
        u = U(map_key_policy={"role": 1}, read_size=1)
        u.feed(data)
        assert u.read_map_header() == 2
        assert u.unpack() == "role" and u.unpack() == 1
        with pytest.raises(MapKeyError) as err:
            getattr(u, action)()
        assert err.value.position == 14
        assert err.value.canonical == "role"


def test_skip_of_unseen_nested_map_is_not_part_of_control_map():
    control = map_pairs([("role", 1), ("extra", {"role": 2}), ("scope", 3)])
    u = U(map_key_policy={"role": 1, "extra": 1, "scope": 1}, read_size=1)
    u.feed(control)
    assert u.read_map_header() == 3
    assert u.unpack() == "role" and u.unpack() == 1
    assert u.skip() is None and u.skip() is None
    assert u.unpack() == "scope" and u.unpack() == 3


def test_policy_off_preserves_existing_output():
    data = map_pairs([("role", 1), ("role", 2)])
    assert fallback.unpackb(data) == {"role": 2}
    assert fallback.unpackb(data, object_pairs_hook=list) == [("role", 1), ("role", 2)]
    assert fallback.unpackb(data, raw=True) == {b"role": 2}
