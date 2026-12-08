from kombu import Connection
with Connection('memory://') as c:
 q=c.SimpleQueue('baseline'); q.put({'id': 1}); msg=q.get(block=False); assert msg.payload=={'id':1}; msg.ack(); q.close()
print("baseline OK")
