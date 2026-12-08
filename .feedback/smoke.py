import uvicorn
from uvicorn.protocols.websockets.websockets_impl import WebSocketProtocol
async def app(scope,receive,send): pass
c=uvicorn.Config(app,loop='asyncio',ws='websockets'); c.load(); assert c.ws_protocol_class is WebSocketProtocol
print("baseline OK")
