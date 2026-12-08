from tempfile import TemporaryDirectory
from pathlib import Path
from durus.connection import Connection
from durus.file_storage import FileStorage
with TemporaryDirectory() as p:
 path=str(Path(p)/'demo.durus'); st=FileStorage(path); c=Connection(st); c.get_root()['key']='yes'; c.commit(); st.close()
 st=FileStorage(path); assert Connection(st).get_root()['key']=='yes'; st.close()
print("baseline OK")
