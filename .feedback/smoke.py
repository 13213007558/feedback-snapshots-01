from pathlib import Path
from tempfile import TemporaryDirectory
from lsm import LSM
with TemporaryDirectory() as folder:
    path = str(Path(folder) / "baseline.lsm")
    db = LSM(path)
    with db.transaction():
        db[b"status"] = b"ready"
    db.close()
    db = LSM(path)
    assert db[b"status"] == b"ready"
    db.close()
print("baseline OK")
