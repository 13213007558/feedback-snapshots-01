from tempfile import TemporaryDirectory
from pathlib import Path
from huey.storage import SqliteStorage
with TemporaryDirectory() as p:
 s=SqliteStorage('baseline',filename=str(Path(p)/'test.db')); s.enqueue(b'demo'); assert s.dequeue()==b'demo'
print("baseline OK")
