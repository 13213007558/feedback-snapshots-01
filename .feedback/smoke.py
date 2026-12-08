from peewee import Model, BlobField
from playhouse.sqlite_ext import SqliteExtDatabase, CSqliteExtDatabase
from tempfile import TemporaryDirectory
from pathlib import Path
with TemporaryDirectory() as p:
 db=CSqliteExtDatabase(str(Path(p)/'test.db'),pragmas={'journal_mode':'wal'})
 class Item(Model):
  body=BlobField()
  class Meta: database=db
 db.create_tables([Item]); item=Item.create(body=b'demo'); assert Item.get_by_id(item.id).body==b'demo'; db.close()
print("baseline OK")
