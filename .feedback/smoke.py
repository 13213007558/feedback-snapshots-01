from io import BytesIO
from dpkt.pcapng import Reader, Writer
stream = BytesIO()
Writer(stream).writepkt(b"base", ts=1.0)
stream.seek(0)
assert list(Reader(stream)) == [(1.0, b"base")]
print("baseline OK")
