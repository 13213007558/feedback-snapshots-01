from lz4.frame import compress, decompress
data = b"baseline" * 256
assert decompress(compress(data)) == data
print("baseline OK")
