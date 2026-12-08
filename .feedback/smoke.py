from sqlite_utils import Database
from tempfile import TemporaryDirectory
from pathlib import Path
with TemporaryDirectory() as p:
 db=Database(Path(p)/'test.db'); db.enable_wal(); db['items'].insert({'id':1,'label':'baseline'},pk='id'); assert db['items'].get(1)['label']=='baseline'; db.conn.close()
print("baseline OK")
