"""
$URL: svn+ssh://svn.mems-exchange.org/repos/trunk/durus/file_storage.py $
$Id: file_storage.py 31299 2008-11-19 19:52:31Z dbinger $
"""
from datetime import datetime
import heapq
import os
from durus.file import File
from durus.logger import log, is_logging
from durus.serialize import unpack_record, split_oids
from durus.storage import Storage
from durus.utils import int8_to_str, str_to_int8, IntSet
from durus.utils import read, write, read_int8_str, write_int8_str
from durus.utils import read_int8, write_int8, ShortRead, iteritems
from durus.utils import write_int4, read_int4, read_int4_str, write_int4_str
from durus.utils import dumps, loads, as_bytes, byte_string
from zlib import compress, decompress, crc32, error as zlib_error
import durus.connection


# Pack generations are marked with a small trailer written at the very end
# of a packed file.  The header's index offset points at the index record,
# which covers every object record before it.  The trailer is therefore
# outside the index's coverage and can be appended without rewriting it.
#
#   marker: 8 bytes
#   generation: 8 bytes big-endian
#   index_offset: 8 bytes big-endian
#   coverage_end: 8 bytes big-endian
#   record_count: 8 bytes big-endian
#   object_crc: 4 bytes big-endian
#   index_crc: 4 bytes big-endian
#
# The trailing fields bind together the object bytes, the index record, and
# the generation.  A reader only trusts a marked generation when both CRCs
# and the offsets agree with the file.  Since the index is written after the
# objects and the trailer after both, a crash can leave at worst a partial
# trailer; it cannot publish a mixed index/object pair as the same
# generation.  Older files simply have no trailer and are treated as
# generation zero.
GENERATION_MAGIC = as_bytes("DFS2GEN\0")
GENERATION_SIZE = 8 + 8 + 8 + 8 + 8 + 4 + 4


def _region_crc(fp, start, end, chunk_size=1024 * 1024):
    """CRC of a file region, read in bounded chunks."""
    crc = 0
    fp.seek(start)
    while start < end:
        n = min(chunk_size, end - start)
        data = read(fp, n)
        crc = crc32(data, crc) & 0xffffffff
        start += n
    return crc


def _sync_directory(path):
    """Best effort fsync of the directory containing path."""
    directory = os.path.dirname(path) or '.'
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _write_index_at(fp, index, index_offset):
    """Write an index record at the current position and point the header at it."""
    compressed = compress(dumps(index))
    write_int8_str(fp, compressed)
    saved = fp.tell()
    fp.seek(len(FileStorage2.MAGIC))
    write_int8(fp, index_offset)
    fp.seek(saved)


def _read_index(compressed):
    """Decode a pickled index and normalize its keys to bytes."""
    try:
        index = loads(decompress(compressed))
    except Exception:
        return None
    if not isinstance(index, dict):
        return None
    result = {}
    for oid, offset in iteritems(index):
        if isinstance(oid, byte_string):
            key = oid
        else:
            try:
                key = oid.encode('latin1')
            except AttributeError:
                return None
        if not isinstance(offset, int) or offset < 14:
            return None
        result[key] = offset
    return result


def _inspect_open_file(fp, strict=False):
    """Inspect a DFS20 file using constant memory.

    Returns None if the header or index metadata is unusable.  Otherwise
    returns a dictionary describing the generation marker (if any) and the
    offset where the last complete transaction ends.  If the file has a
    torn transaction tail, ``torn_offset`` gives its start.  The index
    mapping is deliberately not decoded here; recovery decisions need only
    the marker and the transaction boundaries, so a large index is not
    temporarily duplicated in memory.

    With strict=True the file must end exactly after a complete
    transaction (or after the generation marker when there are no
    transactions).
    """
    try:
        fp.seek(0, 2)
        size = fp.tell()
        fp.seek(0)
        if read(fp, len(FileStorage2.MAGIC)) != FileStorage2.MAGIC:
            return None
        index_offset = read_int8(fp)
        if not 14 <= index_offset < size:
            return None
        fp.seek(index_offset)
        index_length = read_int8(fp)
        index_end = index_offset + 8 + index_length
        if index_end > size:
            return None

        fp.seek(index_end)
        generation = 0
        has_marker = False
        marker_generation = 0
        try:
            marker = read(fp, len(GENERATION_MAGIC))
        except ShortRead:
            marker = None
        if marker == GENERATION_MAGIC:
            try:
                marker_generation = read_int8(fp)
                marker_index_offset = read_int8(fp)
                coverage_end = read_int8(fp)
                read_int8(fp)  # record count is checked with the index
                marker_object_crc = read_int4(fp)
                marker_index_crc = read_int4(fp)
            except ShortRead:
                marker_generation = 0
            else:
                if (marker_index_offset == index_offset and
                        coverage_end == index_end + GENERATION_SIZE):
                    object_crc = _region_crc(fp, 0, index_offset)
                    index_crc = _region_crc(fp, index_offset, index_end)
                    if (marker_object_crc == object_crc and
                            marker_index_crc == index_crc):
                        generation = marker_generation
                        has_marker = True
        transaction_start = index_end + (GENERATION_SIZE if has_marker else 0)
        if transaction_start > size:
            return None

        fp.seek(transaction_start)
        good_end = transaction_start
        torn_offset = None
        while fp.tell() < size:
            transaction_start = fp.tell()
            position = transaction_start
            complete = True
            while True:
                if position + 4 > size:
                    complete = False
                    break
                fp.seek(position)
                length = read_int4(fp)
                if length == 0:
                    position += 4
                    break
                if length < 12 or position + 4 + length > size:
                    complete = False
                    break
                position += 4 + length
            if not complete:
                torn_offset = transaction_start
                break
            good_end = position

        if strict and (torn_offset is not None or good_end != size):
            return None
        return {
            'size': size,
            'index_offset': index_offset,
            'index_end': index_end,
            'generation': generation,
            'has_marker': has_marker,
            'transaction_start': index_end,
            'good_end': good_end,
            'torn_offset': torn_offset,
        }
    except (ShortRead, ValueError, IOError, TypeError, zlib_error):
        return None


def _inspect_path(path, strict=False):
    try:
        with open(path, 'rb') as fp:
            return _inspect_open_file(fp, strict=strict)
    except (OSError, IOError):
        return None


def _truncate_to_good_end(path, info):
    """Drop a torn transaction tail, if present."""
    if info is None or info['torn_offset'] is None:
        return
    with open(path, 'r+b') as fp:
        fp.seek(info['good_end'])
        fp.truncate()
        fp.flush()
        os.fsync(fp.fileno())


def _choose_generation(active, candidate, archive):
    """Pick the generation that should be opened.

    A marked generation is newer than an unmarked one.  Between two marked
    generations the larger number wins.  If neither marked generation has
    a trustworthy marker, the file with the most complete data wins; a
    legacy file with appended transactions beats a packed candidate that
    lacks those transactions because its index covers less than the whole
    file.  An archive is only used when neither active nor candidate is
    complete.
    """
    choices = []
    if active is not None:
        choices.append(('active', active))
    if candidate is not None:
        choices.append(('candidate', candidate))
    valid = [(role, info) for role, info in choices if info['has_marker']]
    if valid:
        no_torn = [(role, info) for role, info in valid
                   if info['torn_offset'] is None]
        if not no_torn:
            return None, None
        role, info = max(no_torn, key=lambda item: (
            item[1]['generation'], item[1]['good_end']))
        return role, info
    if choices:
        no_torn = [(role, info) for role, info in choices
                   if info['torn_offset'] is None]
        if no_torn:
            role, info = max(no_torn, key=lambda item: (
                item[1]['good_end'], item[1]['size']))
            return role, info
    if archive is not None and archive['torn_offset'] is None:
        return 'archive', archive
    return None, None


def recover_pack_handoff(path, readonly=False):
    """Resolve the files left by an interrupted pack.

    Returns the file that should be opened.  In writable mode the chosen
    generation is also published as the active path and the previous
    active generation is kept as ``<path>.prepack``.  In readonly mode the
    best complete generation is returned without changing any file.
    """
    candidate_path = path + '.pack'
    archive_path = path + '.prepack'
    active_exists = os.path.isfile(path)
    candidate_exists = os.path.isfile(candidate_path)
    archive_exists = os.path.isfile(archive_path)

    active = _inspect_path(path, strict=False) if active_exists else None
    candidate = (_inspect_path(candidate_path, strict=True)
                 if candidate_exists else None)
    archive = None
    if archive_exists:
        archive = _inspect_path(archive_path, strict=False)

    chosen_role, chosen = _choose_generation(active, candidate, archive)
    if chosen_role is None:
        return path
    if chosen_role == 'archive':
        chosen_path = archive_path
    elif chosen_role == 'candidate':
        chosen_path = candidate_path
    else:
        chosen_path = path

    if readonly or chosen_role == 'active':
        return chosen_path

    if chosen_role == 'candidate':
        # The active path may be older than the candidate, or it may be
        # incomplete.  Preserve whichever complete generation it holds.
        if active is not None:
            if active['torn_offset'] is not None:
                _truncate_to_good_end(path, active)
            os.replace(path, archive_path)
        os.replace(candidate_path, path)
    else:
        os.replace(archive_path, path)
    _sync_directory(path)
    return path


class FileStorage2(Storage):
    """
    This is the standard FileStorage implementation in Durus 3.7,
    and deprecated in Durus 3.8.

    Instance attributes:
      fp : file
      index : { oid:string : offset:int }
        Gives the offset of the current version of each oid.
      pending_records : { oid:str : record:str }
        Object records are accumulated here during a commit.
      pack_extra : [oid:str] | None
        oids of objects that have been committed after the pack began.  It is
        None if a pack is not in progress.

     Abbreviations:

         int4: a 4 byte unsigned big-endian int8
         int8: a 8 byte unsigned big-endian int8
         oid: object identifier (str_to_int8)

     The file format is as follows:

       1) a 6-byte distinguishing "magic" string
       2) the offset to the start of the index record (int8)
       3) zero or more transaction records
       4) the index record
       5) zero or more transaction records

     The index record consists of:

       1) the number of bytes in rest of the record (int8)
       2) a zlib compressed pickle of a dictionary.  The dictionary maps
          oids to file offsets for all objects records that preceed the
          index in the file.

     A transaction record consists of:

       1) zero of more object records
       2) int4 zero (i.e. 4 null bytes)

     An object record consists of:

       1) the number of bytes in rest of the record (int4)
       2) an oid (int8)
       3) the number of bytes in the following field.
       4) the pickle of the object's class followed by the zlib compressed
          pickle of the object's state.  These pickles are produced in
          sequence using the same pickler, with pickle protocol 2.
       5) a sequence of oids of persistent objects referenced in the pickled
          object state.  It is possible to collect these by unpickling the
          object state, but they are included directly here for faster access.
    """

    MAGIC = as_bytes("DFS20\0")

    _PACK_INCREMENT = 20 # number of records to pack before yielding

    def __init__(self, file=None, readonly=False, repair=False):
        """(file:str=None, readonly:bool=False, repair:bool=False)
        If file is empty (or None), a temporary file will be used.
        """
        self.oid = -1
        self.readonly = readonly
        if file is None:
            file = File()
            assert not readonly
            assert not repair
        elif not hasattr(file, 'seek'):
            if (not file or not os.path.exists(file) or
                    os.path.exists(file + '.pack')):
                file = recover_pack_handoff(file, readonly=readonly)
            file = File(file, readonly=readonly)
        if not readonly:
            file.obtain_lock()
        self.fp = file
        self.pending_records = {}
        self.pack_extra = None
        self._good_end = None
        self.fp.seek(0, 2)
        if self.fp.tell() != 0:
            assert self.has_format(self.fp)
        else:
            # Write header for new file.
            self.fp.seek(len(self.MAGIC))
            self._write_header(self.fp)
            self._write_index(self.fp, {})

        self.index = {}
        self.generation = 0
        self._build_index(repair)
        max_oid = -1
        for oid in self.index:
            max_oid = max(max_oid, str_to_int8(oid))
        self.oid = max_oid
        self.invalid = set()

    @classmethod
    def has_format(klass, file):
        file.seek(0)
        try:
            if klass.MAGIC == read(file, len(klass.MAGIC)):
                return True
        except ShortRead:
            pass
        return False

    def _write_header(self, fp):
        fp.seek(0, 2)
        assert fp.tell() == 0
        write(fp, self.MAGIC)
        write_int8(fp, 0) # index offset

    def new_oid(self):
        self.oid += 1
        return int8_to_str(self.oid)

    def load(self, oid):
        offset = self.index[oid]
        self.fp.seek(offset)
        return self._read_block()

    def begin(self):
        pass

    def store(self, oid, record):
        """Add a record during a commit."""
        self.pending_records[oid] = record

    def _generate_pending_records(self):
        for oid, record in iteritems(self.pending_records):
            yield oid, record

    def end(self, handle_invalidations=None):
        """Complete a commit.
        """
        index = {}
        # A previously interrupted append may have left a partial
        # transaction at the end of the file.  It was never acknowledged
        # and cannot be read back, so remove it before appending.  Without
        # this, the new transaction would sit behind an unreadable frame
        # and would never become visible.
        if self._good_end is not None:
            self.fp.seek(0, 2)
            if self.fp.tell() != self._good_end:
                self._truncate_after(self._good_end)
        for z in self._write_transaction(
            self.fp, self._generate_pending_records(), index):
            pass
        self.fp.flush()
        self.fp.fsync()
        self._good_end = self.fp.tell()
        if is_logging(20):
            log(20, "Transaction at [%s] end=%s" % (datetime.now(),
                                                    self.fp.tell()))
        self.index.update(index)
        if self.pack_extra is not None:
            self.pack_extra.extend(index)
        self.pending_records.clear()

    def sync(self):
        """() -> [str]
        """
        result = list(self.invalid)
        self.invalid.clear()
        return result

    def get_filename(self):
        """() -> str
        The name of the file.
        If a tempfile is being used, the name will change when it is packed.
        """
        return self.fp.get_name()

    def _write_transaction(self, fp, records, index):
        fp.seek(0, 2)
        for i, (oid, record) in enumerate(records):
            full_record = self._disk_format(record)
            index[oid] = fp.tell()
            write_int4_str(fp, full_record)
            if i % self._PACK_INCREMENT == 0:
                yield None
        write_int4(fp, 0) # terminator

    def _disk_format(self, record):
        return record

    def gen_oid_record(self, start_oid=None, batch_size=100):
        if start_oid is None:
            for oid, offset in iteritems(self.index):
                yield oid, self.load(oid)
        else:
            for item in Storage.gen_oid_record(
                self, start_oid=start_oid, batch_size=batch_size):
                yield item

    def _packer(self):
        name = self.fp.get_name()
        prepack_name = name + '.prepack'
        pack_name = name + '.pack'
        packed = File(pack_name)
        if len(packed) > 0:
            # packed contains data left from an incomplete pack attempt.
            packed.seek(0)
            packed.truncate()
        self._write_header(packed)
        # find all reachable objects.  Note that when we yield, new
        # commits may happen and pack_extra will contain new or modified
        # OIDs.
        index = {}
        def gen_reachable_records():
            # we order the todo queue by file offset. The hope is that the
            # packed file will be mostly the same as the old file in order
            # to speed up the rsync delta process.
            default_rank = 2**64
            pack_todo = [(0, durus.connection.ROOT_OID)]
            while pack_todo or self.pack_extra:
                if self.pack_extra:
                    oid = self.pack_extra.pop()
                    # note we don't check 'index' because it could be an
                    # object that got updated since the pack began and in
                    # that case we have to write the new record to the pack
                    # file
                else:
                    rank, oid = heapq.heappop(pack_todo)
                    if oid in index:
                        # we already wrote this object record
                        continue
                record = self.load(oid)
                oid2, data, refdata = unpack_record(record)
                assert oid == oid2
                # ensure we have records for objects referenced
                for ref_oid in split_oids(refdata):
                    item = (self.index.get(ref_oid, default_rank), ref_oid)
                    heapq.heappush(pack_todo, item)
                yield (oid, record)
        for z in self._write_transaction(
            packed, gen_reachable_records(), index):
            yield None # incremental pack, allow clients to be served
        index_offset = packed.tell()
        _write_index_at(packed, index, index_offset)
        index_end = packed.tell()
        object_crc = _region_crc(packed, 0, index_offset)
        index_crc = _region_crc(packed, index_offset, index_end)
        generation = self.generation + 1
        write(packed, GENERATION_MAGIC)
        write_int8(packed, generation)
        write_int8(packed, index_offset)
        write_int8(packed, index_end + GENERATION_SIZE)
        write_int8(packed, len(index))
        write_int4(packed, object_crc)
        write_int4(packed, index_crc)
        packed.fsync()
        published_end = packed.tell()
        if self.fp.is_temporary():
            self.fp.close()
            packed.rename(name)
            self.fp = packed
        else:
            # The pack candidate has been fully written and synced.  Put
            # the current active generation into the archive and then
            # atomically publish the candidate.  os.replace() never
            # leaves the active path missing.
            self.fp.close()
            os.replace(name, prepack_name)
            os.replace(pack_name, name)
            _sync_directory(name)
            self.fp = File(name)
        self.generation = generation
        self._good_end = published_end
        for oid in self.index:
            if oid not in index:
                self.invalid.add(oid)
        self.index = index
        self.pack_extra = None

    def get_packer(self):
        """Return an incremental packer (a generator).  Each time next() is
        called, up to _PACK_INCREMENT records will be packed.  Note that the
        generator must be exhausted before calling get_packer() again.
        """
        assert not self.fp.is_temporary()
        assert not self.fp.is_readonly()
        if self.pack_extra is not None or self.pending_records:
            return ()
        else:
            self.pack_extra = []
            return self._packer()

    def pack(self):
        for z in self.get_packer():
            pass

    def close(self):
        self.fp.close()

    def _read_block(self):
        return read_int4_str(self.fp)

    def _build_index(self, repair):
        self.fp.seek(0)
        if read(self.fp, len(self.MAGIC)) != self.MAGIC:
            raise IOError("invalid storage (missing magic in %r)" % self.fp)
        index_offset = read_int8(self.fp)
        assert index_offset > 0
        self.fp.seek(index_offset)
        try:
            tmp_index = loads(decompress(read_int8_str(self.fp)))
        except (ValueError, TypeError, IOError, zlib_error) as exc:
            raise IOError("invalid storage index: %s" % exc)
        index_end = self.fp.tell()
        self.index = {}
        def oid_as_bytes(oid):
            if isinstance(oid, byte_string):
                return oid
            else:
                return oid.encode('latin1')
        for tmp_oid in tmp_index:
            self.index[oid_as_bytes(tmp_oid)] = tmp_index[tmp_oid]
        del tmp_index
        self.generation = 0
        self.fp.seek(index_end)
        marker = None
        try:
            marker = read(self.fp, len(GENERATION_MAGIC))
        except ShortRead:
            pass
        if marker == GENERATION_MAGIC:
            try:
                generation = read_int8(self.fp)
                marker_index_offset = read_int8(self.fp)
                coverage_end = read_int8(self.fp)
                record_count = read_int8(self.fp)
                marker_object_crc = read_int4(self.fp)
                marker_index_crc = read_int4(self.fp)
            except ShortRead:
                self.fp.seek(index_end)
            else:
                object_crc = _region_crc(
                    self.fp, 0, marker_index_offset)
                index_crc = _region_crc(
                    self.fp, marker_index_offset, index_end)
                if (marker_index_offset == index_offset and
                        coverage_end == index_end + GENERATION_SIZE and
                        record_count == len(self.index) and
                        marker_object_crc == object_crc and
                        marker_index_crc == index_crc):
                    self.generation = generation
                    self.fp.seek(coverage_end)
                else:
                    # The marker does not describe this index.  Do not
                    # trust either one; leave the file untouched and
                    # read it as a legacy generation without a marker.
                    self.fp.seek(index_end)
        else:
            self.fp.seek(index_end)
        good_end = self._skip_to_complete_end()
        if repair and not self.readonly:
            self._truncate_after(good_end)
        self._good_end = good_end

    def _read_transaction_offsets(self):
        """Read one transaction starting at the current position.

        Returns a mapping of oid to record offset if the transaction is
        complete.  Returns None if the file ends in a partial transaction.
        """
        transaction_start = self.fp.tell()
        oids = {}
        while True:
            position = self.fp.tell()
            try:
                record = self._read_block()
            except (ValueError, IOError):
                return None
            if len(record) == 0:
                return oids
            if len(record) < 12:
                return None
            oids[record[0:8]] = position

    def _skip_to_complete_end(self):
        good_end = self.fp.tell()
        while True:
            self.fp.seek(good_end)
            try:
                size = os.fstat(self.fp.file.fileno()).st_size
            except (AttributeError, OSError):
                size = None
            if size is not None and good_end >= size:
                break
            oids = self._read_transaction_offsets()
            if oids is None:
                break
            self.index.update(oids)
            good_end = self.fp.tell()
        self.fp.seek(good_end)
        return good_end

    def _truncate_after(self, offset):
        self.fp.seek(offset)
        self.fp.truncate()
        self.fp.flush()
        self.fp.fsync()

    def _write_index(self, fp, index):
        _write_index_at(fp, index, fp.tell())

    def create_from_records(self, oid_records):
        assert not self.fp.is_readonly()
        self.fp.seek(0)
        self.fp.truncate()
        self._write_header(self.fp)
        index = {}
        for z in self._write_transaction(self.fp, oid_records, index):
            pass
        self._write_index(self.fp, index)
        self.fp.flush()
        self.fp.fsync()
