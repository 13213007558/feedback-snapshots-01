import plyvel
from tempfile import TemporaryDirectory
with TemporaryDirectory() as p:
 db=plyvel.DB(p,create_if_missing=True); db.put(b'k',b'old'); s=db.snapshot(); db.put(b'k',b'new'); assert s.get(b'k')==b'old' and db.get(b'k')==b'new'; s.close(); db.close()
print("baseline OK")
