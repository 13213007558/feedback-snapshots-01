import cbor2
record = {"id": 1, "payload": [b"baseline", None, True]}
assert cbor2.loads(cbor2.dumps(record)) == record
print("baseline OK")
