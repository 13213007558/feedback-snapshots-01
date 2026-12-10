# this is a package

from ZODB.FileStorage.FileStorage import FileIterator
from ZODB.FileStorage.FileStorage import FileStorage
from ZODB.FileStorage.FileStorage import Record
from ZODB.FileStorage.FileStorage import TransactionRecord
from ZODB.FileStorage.FileStorage import packed_version
from ZODB.FileStorage.archive import ArchiveBatch
from ZODB.FileStorage.archive import ArchiveCheckpoint
from ZODB.FileStorage.archive import ArchiveGap
from ZODB.FileStorage.archive import CheckpointStore
from ZODB.FileStorage.archive import Resolution
from ZODB.FileStorage.archive import TransactionArchive


# BBB Alias for compatibility
RecordIterator = TransactionRecord
