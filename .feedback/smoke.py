from gunicorn.config import Config
from gunicorn.workers.workertmp import WorkerTmp
w=WorkerTmp(Config()); w.notify(); assert w.last_update()>0; w.close()
print("baseline OK")
