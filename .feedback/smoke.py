from io import BytesIO
import zstandard as z
s=b'baseline'*32768
p=z.ZstdCompressor().compress(s)
assert z.ZstdDecompressor().stream_reader(BytesIO(p)).read()==s
print("baseline OK")
