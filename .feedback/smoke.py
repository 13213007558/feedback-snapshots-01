from redis import Redis
from rq import Queue
from rq.results import Result
q=Queue('events',connection=Redis()); assert q.name=='events' and Result
print("baseline OK")
