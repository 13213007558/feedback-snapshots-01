import asyncpg
from asyncpg import protocol
p=asyncpg.create_pool('postgresql://localhost/feedback',min_size=0,max_size=2); assert p.get_max_size()==2 and protocol.PROTOCOL_VERSION if hasattr(protocol,'PROTOCOL_VERSION') else p.get_max_size()==2
print("baseline OK")
