import aio_pika
from aio_pika.robust_connection import RobustConnection
from aio_pika import Message
assert Message(b'demo').body==b'demo' and hasattr(RobustConnection,'reconnect')
print("baseline OK")
