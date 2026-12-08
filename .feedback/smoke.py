from tempfile import TemporaryDirectory
from pathlib import Path
from ZODB import DB,FileStorage
import transaction
with TemporaryDirectory() as p:
 st=FileStorage.FileStorage(str(Path(p)/'lab.fs')); db=DB(st); conn=db.open(); conn.root()['k']=1; transaction.commit(); assert conn.root()['k']==1; conn.close(); db.close()
print("baseline OK")
