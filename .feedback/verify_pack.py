import os
import sys
import socket
import threading
import select
import time
import resource
from tempfile import TemporaryDirectory

sys.path.insert(
    0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


from durus.connection import Connection
from durus.file_storage import FileStorage
from durus.persistent import Persistent
from durus.persistent_dict import PersistentDict
from durus.serialize import unpack_record, split_oids
from durus.utils import int8_to_str
from durus.storage_server import StorageServer, _Client, SocketAddress
from durus.client_storage import ClientStorage


def fresh_walk(path):
    """Rescan the object graph from the root using only the file."""
    storage = FileStorage(path)
    seen = set()
    todo = [int8_to_str(0)]
    missing = []
    while todo:
        oid = todo.pop()
        if oid in seen:
            continue
        seen.add(oid)
        try:
            record = storage.load(oid)
        except Exception as exc:
            missing.append((oid, exc))
            continue
        for ref in split_oids(unpack_record(record)[2]):
            if ref not in seen:
                todo.append(ref)
    storage.close()
    return seen, missing


class PairAddress(SocketAddress):
    def __init__(self, sock):
        self.sock = sock

    def __str__(self):
        return 'socketpair'

    def get_connected_socket(self):
        return self.sock


class Loop(threading.Thread):
    def __init__(self, server):
        threading.Thread.__init__(self)
        self.server = server
        self.daemon = True
        self.error = None

    def run(self):
        server = self.server
        while not server.stopped:
            r, w, e = select.select(server.sockets, [], [], 0.01)
            for sock in r:
                try:
                    server.handle(sock)
                except Exception as exc:
                    # A client closing its socket is not a server error.
                    if sock in server.sockets:
                        server.sockets.remove(sock)
                        server.clients.remove(server._find_client(sock))
                        sock.close()
            if not r and server.packer is not None:
                try:
                    next(server.packer)
                except StopIteration:
                    server.packer = None


def two_client_pack(path):
    store = FileStorage(path)
    server = StorageServer(store, address=None)
    server.stopped = False
    srv1, cli1 = socket.socketpair()
    srv2, cli2 = socket.socketpair()
    for sock in (srv1, srv2):
        server.sockets.append(sock)
    loop = Loop(server)
    loop.start()
    server.clients.append(_Client(srv1, ('a',)))
    server.clients.append(_Client(srv2, ('b',)))
    cs1 = ClientStorage(address=PairAddress(cli1))
    cs2 = ClientStorage(address=PairAddress(cli2))
    c1 = Connection(cs1)
    c2 = Connection(cs2)
    r1 = c1.get_root()
    old = PersistentDict()
    for i in range(8):
        obj = Persistent()
        obj.tag = ('old', i)
        old[str(i)] = obj
    r1['old'] = old
    r1['holder'] = PersistentDict()
    c1.commit()
    c2.abort()
    r2 = c2.get_root()
    old2 = r2['old']
    holder2 = r2['holder']
    # Client 1 replaces the root key: the old branch is detached.
    r1['old'] = Persistent()
    r1['old'].tag = 'new'
    c1.commit()
    c2.abort()
    cs2.pack()
    time.sleep(0.02)
    # Client 2 restores its cached reference while the pack still runs.
    holder2['old'] = old2
    c2.commit()
    c1.abort()
    time.sleep(0.4)
    cs1.close()
    cs2.close()
    server.stopped = True
    loop.join(1)
    store.close()
    seen, missing = fresh_walk(path)
    return seen, missing, loop.error


def stale_reference_after_pack(path):
    storage = FileStorage(path)
    c1 = Connection(storage)
    r1 = c1.get_root()
    old = PersistentDict()
    for i in range(8):
        obj = Persistent()
        obj.tag = ('gone', i)
        old[str(i)] = obj
    r1['gone'] = old
    c1.commit()
    c2 = Connection(storage)
    c2.abort()
    r2 = c2.get_root()
    gone2 = r2['gone']
    gone_oid = gone2._p_oid
    del r1['gone']
    c1.commit()
    c1.pack()
    assert gone_oid not in storage.shelf
    from durus.error import WriteConflictError
    try:
        r2['again'] = gone2
        c2.commit()
    except WriteConflictError:
        c2.abort()
    else:
        raise AssertionError('stale reference was stored')
    storage.close()
    s2 = FileStorage(path)
    seen = set()
    todo = [int8_to_str(0)]
    while todo:
        oid = todo.pop()
        if oid in seen:
            continue
        seen.add(oid)
        record = s2.load(oid)
        for ref in split_oids(unpack_record(record)[2]):
            if ref not in seen:
                todo.append(ref)
    s2.close()
    assert gone_oid not in seen
    return seen, []


def crash_recovery(path):
    storage = FileStorage(path)
    storage.pack()
    prepack = path + '.prepack'
    pack = path + '.pack'
    import shutil
    shutil.copyfile(path, pack)
    os.rename(path, prepack)
    storage.shelf.get_file().close()
    assert not os.path.exists(path)
    recovered = FileStorage(path)
    recovered.close()
    seen, missing = fresh_walk(path)
    assert not os.path.exists(pack)
    return seen, missing


def memory_and_reopen(path):
    def rss():
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024 * 1024)
    before = rss()
    storage = FileStorage(path)
    packer = storage.get_packer()
    peak = before
    while True:
        try:
            next(packer)
        except StopIteration:
            break
        peak = max(peak, rss())
    print('pack peak extra: %.2f MiB (before %.2f, peak %.2f)'
          % (peak - before, before, peak))
    storage.close()
    seen, missing = fresh_walk(path)
    return seen, missing, peak - before


def run_memory_child(path):
    """Run the measurement in a fresh interpreter so its RSS baseline is
    just the storage code, not the sample-building caches."""
    import subprocess
    here = os.path.abspath(__file__)
    child = '\n'.join([
        'import sys, os, resource',
        'sys.path.insert(0, os.path.dirname(%r))' % here,
        'from verify_pack import memory_and_reopen',
        'seen, missing, extra = memory_and_reopen(%r)' % path,
        'print("measured extra=%.2f reachable=%d missing=%d"'
        ' % (extra, len(seen), len(missing)))',
    ])
    result = subprocess.run([sys.executable, '-c', child],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    for line in result.stdout.splitlines():
        if line.startswith('measured'):
            print(line)


def build_sample(path):
    storage = FileStorage(path)
    conn = Connection(storage)
    root = conn.get_root()
    live = PersistentDict()
    root['live'] = live
    conn.commit()
    for i in range(1057):
        obj = Persistent()
        obj.payload = os.urandom(62 * 1024)
        live[str(i)] = obj
        conn.commit()
        del obj
        if i % 10 == 0:
            conn.abort()
    dead = PersistentDict()
    root['dead'] = dead
    conn.commit()
    for i in range(1057):
        obj = Persistent()
        obj.payload = os.urandom(62 * 1024)
        dead[str(i)] = obj
        conn.commit()
        del obj
        if i % 10 == 0:
            conn.abort()
    del root['dead']
    conn.commit()
    conn.abort()
    storage.close()


def main():
    with TemporaryDirectory() as tmp:
        path = os.path.join(tmp, 'two-client.durus')
        seen, missing, err = two_client_pack(path)
        print('two-client pack: reachable=%d missing=%d server_error=%r'
              % (len(seen), len(missing), err))
        assert not missing

        path2 = os.path.join(tmp, 'stale.durus')
        seen, missing = stale_reference_after_pack(path2)
        print('stale ref after pack: missing=%d' % len(missing))
        assert not missing

        path3 = os.path.join(tmp, 'crash.durus')
        seed = FileStorage(path3)
        conn = Connection(seed)
        conn.get_root()['live'] = Persistent()
        conn.commit()
        seed.close()
        seen, missing = crash_recovery(path3)
        print('crash between renames: reachable=%d missing=%d'
              % (len(seen), len(missing)))
        assert not missing

        path4 = os.path.join(tmp, 'mem.durus')
        build_sample(path4)
        print('sample file: %.1f MiB'
              % (os.stat(path4).st_size / (1024 * 1024)))
        run_memory_child(path4)

    print('verify_pack OK')


if __name__ == '__main__':
    main()
