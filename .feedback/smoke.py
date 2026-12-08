import apsw
from tempfile import TemporaryDirectory
from pathlib import Path
with TemporaryDirectory() as p:
 db=apsw.Connection(str(Path(p)/'lab.db')); assert db.pragma('journal_mode','wal')=='wal'; db.execute('create table demo(n)'); db.execute('insert into demo values(23)'); assert list(db.execute('select n from demo'))==[(23,)]; db.wal_checkpoint(); db.close()
print("baseline OK")
