from msgpack import Packer, packb, unpackb


def test_unpack_buffer():
    from array import array

    buf = array("b")
    buf.frombytes(packb((b"foo", b"bar")))
    obj = unpackb(buf, use_list=1)
    assert [b"foo", b"bar"] == obj


def test_unpack_bytearray():
    buf = bytearray(packb((b"foo", b"bar")))
    obj = unpackb(buf, use_list=1)
    assert [b"foo", b"bar"] == obj
    expected_type = bytes
    assert all(type(s) is expected_type for s in obj)


def test_unpack_memoryview():
    buf = bytearray(packb((b"foo", b"bar")))
    view = memoryview(buf)
    obj = unpackb(view, use_list=1)
    assert [b"foo", b"bar"] == obj
    expected_type = bytes
    assert all(type(s) is expected_type for s in obj)


def test_packer_getbuffer():
    packer = Packer(autoreset=False)
    packer.pack_array_header(2)
    packer.pack(42)
    packer.pack("hello")
    buffer = packer.getbuffer()
    assert isinstance(buffer, memoryview)
    assert bytes(buffer) == b"\x92*\xa5hello"

    # Packing while a view is exported is allowed, but it must not change
    # the bytes that view already published.
    published = bytes(buffer)
    packer.pack(42)
    assert bytes(buffer) == published
    buffer.release()

    if Packer.__module__ == "msgpack._cmsgpack":  # only for Cython
        assert bytes(packer) == b"\x92*\xa5hello*"
    else:
        assert packer.bytes() == b"\x92*\xa5hello*"


def test_streamed_handoff_keeps_peak_rss_low():
    """Publishing a 16 MiB stream frame by frame must not retain the stream."""
    import gc
    import resource

    def rss() -> int:
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss

    total = 16 * 1024 * 1024
    frame = b"y" * 65536
    gc.collect()
    base = rss()

    expected = packb(frame)
    packer = Packer(autoreset=False)
    for _ in range(total // len(frame)):
        packer.pack(frame)
        view = packer.getbuffer()
        assert bytes(view) == expected
        view.release()
        packer.reset()

    # A streaming hand-off must not keep the whole stream (or per-frame
    # copies) alive.
    assert rss() - base < 12 * 1024 * 1024
