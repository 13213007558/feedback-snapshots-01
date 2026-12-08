"""
$URL$
$Id$
"""
from datetime import datetime
import heapq
import os
from durus.error import DurusKeyError
from durus.error import WriteConflictError
from durus.file import File
from durus.logger import log, is_logging
from durus.serialize import unpack_record, split_oids
from durus.shelf import Shelf
from durus.storage import Storage
from durus.utils import int8_to_str, str_to_int8, IntSet, iteritems
import durus.connection


class FileStorage (Storage):
    """
    A ShelfStorage us a FileStorage that uses the Shelf format for the data.
    The offset index of a shelf is stored in a format that makes it usable
    directly from the disk.  This offers some advantage in startup time
    and memory usage.

    This FileStorage implementation is experimental in Durus 3.7,
    and standard in Durus 3.8.

    Instance attributes:
      shelf : Shelf
        Contains the stored records.  This wraps a file.
        See Shelf docs for details of the file format.
      allocated_unused_oids : set([string])
        Contains the oids that have been allocated but not yet used.
      pending_records : { oid:str : record:str }
        Object records are accumulated here during a commit.
      pack_extra : [oid:str] | None
        oids of objects that have been committed after the pack began.  It is
        None if a pack is not in progress.
      invalid : set([oid:str])
        set of oids removed by packs since the last call to sync().
    """
    def __init__(self, filename=None, readonly=False, repair=False):
        if filename is not None and not readonly:
            self.recover(filename)
        self.shelf = Shelf(filename, readonly=readonly, repair=repair)
        if filename is not None and not readonly:
            # Only the .pack scratch file is disposable.  A .prepack is
            # the point-in-time copy kept after a successful pack, so it
            # must survive ordinary opens.
            self.discard_stale_files(filename)
        self.pending_records = {}
        self.allocated_unused_oids = set()
        self.pack_extra = None
        self.invalid = set()

    @staticmethod
    def recover(filename):
        """Resume an interrupted pack before the main file is opened.

        A pack writes a complete replacement into ``filename + '.pack'``
        and fsyncs it before touching the main file.  The main file is
        then renamed to ``filename + '.prepack'`` and the replacement is
        renamed into place.  If the main file is gone, the ``.prepack``
        copy (or, if the first rename never happened, the complete
        ``.pack``) is a consistent database and can be restored.

        This runs only when the main file is missing.  If it exists, a
        pack may be running in another process and its side files belong
        to that pack; ``discard_stale_files()`` runs after we have the
        lock and removes only the scratch file.
        """
        if os.path.exists(filename):
            return
        prepack = filename + '.prepack'
        pack = filename + '.pack'
        if os.path.exists(prepack):
            try:
                os.rename(prepack, filename)
            except FileNotFoundError:
                pass
        elif os.path.exists(pack):
            try:
                os.rename(pack, filename)
            except FileNotFoundError:
                pass

    @staticmethod
    def discard_stale_files(filename):
        try:
            os.unlink(filename + '.pack')
        except FileNotFoundError:
            pass

    def get_filename(self):
        """() -> str
        Returns the full path name of the file that contains the data.
        """
        return self.shelf.get_file().get_name()

    @classmethod
    def has_format(klass, file):
        """(File) -> bool
        Does the given file contain the expected header string?
        """
        return Shelf.has_format(file)

    def load(self, oid):
        """(str) -> str"""
        result = self.shelf.get_value(oid)
        if result is None:
            raise DurusKeyError(oid)
        return result

    def begin(self):
        self.pending_records.clear()

    def store(self, oid, record):
        """(str, str)"""
        self.pending_records[oid] = record
        if (oid not in self.allocated_unused_oids and
            oid not in self.shelf and
            oid != int8_to_str(0)):
            self.begin()
            raise ValueError("oid %r is a surprise" % oid)

    def end(self, handle_invalidations=None):
        """Write the pending records as one transaction.

        A pack can drop records that were unreachable when it ran, while a
        client still holds ghosts for those oids.  If a later commit tries
        to link such a ghost back into the graph, the reference must not
        be stored: it would point at an oid that the pack no longer
        contains.  Refuse the transaction instead and let the caller turn
        it into a conflict so the client reloads the old objects.
        """
        for record in self.pending_records.values():
            for ref_oid in split_oids(unpack_record(record)[2]):
                if (ref_oid not in self.pending_records and
                    ref_oid not in self.shelf):
                    self.begin()
                    raise WriteConflictError([ref_oid])
        self.shelf.store(iteritems(self.pending_records))
        if is_logging(20):
            shelf_file = self.shelf.get_file()
            shelf_file.seek_end()
            pos = shelf_file.tell()
            log(20, "Transaction at [%s] end=%s" % (datetime.now(), pos))
        if self.pack_extra is not None:
            self.pack_extra.update(self.pending_records)
        self.allocated_unused_oids -= set(self.pending_records)
        self.begin()

    def sync(self):
        """() -> [str]
        """
        result = list(self.invalid)
        self.invalid.clear()
        return result

    def gen_oid_record(self, start_oid=None, seen=None, **other):
        if start_oid is None:
            for item in iteritems(self.shelf):
                yield item
        else:
            todo = [start_oid]
            if seen is None:
                seen = IntSet() # This eventually contains them all.
            while todo:
                oid = heapq.heappop(todo)
                if str_to_int8(oid) in seen:
                    continue
                seen.add(str_to_int8(oid))
                record = self.load(oid)
                record_oid, data, refdata = unpack_record(record)
                assert oid == record_oid
                for ref_oid in split_oids(refdata):
                    heapq.heappush(todo, ref_oid)
                yield oid, record

    def new_oid(self):
        while True:
            name = self.shelf.next_name()
            if name in self.allocated_unused_oids:
                continue
            if name in self.invalid:
                continue
            self.allocated_unused_oids.add(name)
            return name

    def get_packer(self):
        if (self.pending_records or
            self.pack_extra is not None or
            self.shelf.get_file().is_temporary() or
            self.shelf.get_file().is_readonly()):
            return (x for x in []) # Don't pack.
        self.pack_extra = set()
        file_path = self.shelf.get_file().get_name()
        file = File(file_path + '.pack')
        file.truncate() # obtains lock and clears.
        assert file.tell() == 0
        def packer():
            yield "started %s" % datetime.now()
            seen = IntSet() # This eventually contains them all.
            items = self.gen_oid_record(start_oid=int8_to_str(0), seen=seen)
            for step in Shelf.generate_shelf(file, items):
                yield step
            file.flush()
            file.fsync()
            shelf = Shelf(file)
            old_shelf = self.shelf
            yield "base written %s" % datetime.now()
            # Find the oids that the traversal dropped.  This is only a
            # first pass: commits that land during the scan, or while the
            # records below are folded in, can make a name live again and
            # that name is then discarded from the invalid set.
            for oid in old_shelf:
                if shelf.get_position(oid) is None:
                    self.invalid.add(oid)
            yield "invalidations identified %s" % datetime.now()
            # Fold in every commit that landed during the traversal,
            # together with the objects it references, and keep folding
            # whatever arrives while this runs.  A client may also link
            # an object back in that the traversal skipped; only after
            # all of those records are written can the file be published.
            while self.pack_extra:
                extra = self.pack_extra
                self.pack_extra = set()
                for oid in extra:
                    seen.discard(str_to_int8(oid))
                for oid in extra:
                    for _, record in self.gen_oid_record(
                            start_oid=oid, seen=seen):
                        shelf.store([(record[:8], record)])
                        self.invalid.discard(record[:8])
                file.flush()
                file.fsync()
                yield len(extra)
            file.flush()
            file.fsync()
            # No yields from here to the renames: a commit must not slip
            # in after the catch-up loop and land in the old file only.
            if not old_shelf.get_file().is_temporary():
                old_shelf.get_file().rename(file_path + '.prepack')
                # File.rename() reopens the renamed file and takes its
                # lock again; close it so a crash here leaves an
                # unlocked, recoverable copy.
                old_shelf.get_file().close()
                shelf.get_file().rename(file_path)
                self.shelf = shelf
            else:
                # Temporary storage is never packed (see get_packer()),
                # but if it were, there is no name to recover from.
                file.close()
            self.pack_extra = None
            yield "finished %s" % datetime.now()
        return packer()

    def pack(self):
        for iteration in self.get_packer():
            pass

    def close(self):
        self.shelf.close()

    def __str__(self):
        return '%s(%r)' % (self.__class__.__name__, self.get_filename())


def TempFileStorage():
    """
    This is just a more explicit way of opening a storage that uses a temporary
    file for the data.  This type of storage can be useful for testing.
    """
    return FileStorage()
