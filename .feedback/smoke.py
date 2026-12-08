import gevent
from gevent.threadpool import ThreadPool
p=ThreadPool(2); assert p.spawn(pow,2,5).get()==32; p.kill()
print("baseline OK")
