import httpx
with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=b"baseline"))) as client:
    assert client.get("http://localhost/").content == b"baseline"
print("baseline OK")
