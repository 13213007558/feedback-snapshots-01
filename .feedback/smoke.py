from redis import Redis, ConnectionPool
from redis.cluster import ClusterPipeline
from redis._parsers.hiredis import _HiredisParser
p=ConnectionPool(protocol=3); c=Redis(connection_pool=p); assert c.get_encoder().encode('lab')==b'lab' and ClusterPipeline and _HiredisParser
print("baseline OK")
