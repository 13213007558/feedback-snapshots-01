from hpack import Encoder, Decoder
encoder, decoder = Encoder(), Decoder()
headers = [(":status", "200"), ("x-baseline", "ok")]
for _ in range(2):
    assert decoder.decode(encoder.encode(headers)) == headers
print("baseline OK")
