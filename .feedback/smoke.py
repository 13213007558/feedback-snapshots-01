from celery import Celery
from celery.worker.control import Panel
app=Celery('baseline', broker='memory://', backend='cache+memory://'); app.conf.task_always_eager=True
@app.task
def sq(x): return x*x
assert sq.delay(4).get()==16 and 'rate_limit' in Panel.data
print("baseline OK")
