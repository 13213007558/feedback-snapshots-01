from psycopg import pq
from psycopg_pool import ConnectionPool, AsyncConnectionPool
p=ConnectionPool('dbname=postgres',min_size=0,max_size=2,open=False); assert p.max_size==2 and pq.version()>120000; p.close()
print("baseline OK")
