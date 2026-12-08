from pika import frame,spec
payload=frame.Method(1,spec.Basic.Ack(3)).marshal(); count,val=frame.decode_frame(payload); assert count==len(payload) and val.method.delivery_tag==3
print("baseline OK")
