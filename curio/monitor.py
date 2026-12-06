# curio/monitor.py
#
# Debugging monitor for curio. To enable the monitor, create a kernel
# and then attach a monitor to it, like this:
#
#    k = Kernel()
#    mon = Monitor(k)
#    k.run(mon.start)
#
# If using the run() function, you can do this:
#
#    run(coro, with_monitor=True)
#
# run() also looks for the CURIOMONITOR environment variable
#
#    env CURIOMONITOR=TRUE python3 someprog.py
#
# If you need to change some aspect of the monitor configuration, you
# can do manual setup:
#
#    k = Kernel()
#    mon = Monitor(k, host, port)
#    k.run(mon.start)
#
# Where host and port configure the network address on which the monitor
# operates.
#
# To connect to the monitor, run python3 -m curio.monitor -H [host] -p [port]. 
#
# Theory of operation:
# --------------------
# The monitor works by opening up a loopback socket on the local
# machine and allowing connections via a tool like telnet or nc.  By
# default, it only allows a connection originating from the local
# machine.  Only a single monitor connection is allowed at any given
# time.
#
# The monitor is implemented externally to Curio using threads.  The
# reason for this is that it allows curio to be monitored even if the
# curio kernel is completely deadlocked, occupied with a large
# CPU-bound task, or otherwise hosed in the some way.  At a minimum,
# you can connect, look at the task table, and see what the tasks are
# doing.

import os
import signal
import time
import socket
import threading
import argparse
import logging
import sys
from collections import namedtuple

# --- Curio
from .task import spawn
from .errors import CancelledError
from . import meta
from . import queue

# ---
log = logging.getLogger(__name__)

MONITOR_HOST = '127.0.0.1'
MONITOR_PORT = 48802

# Implementation of the 'ps' command
def ps(kernel=None, out=sys.stdout):
    if kernel is None:
        kernel = meta._locals.kernel
    headers = ('Task', 'State', 'Cycles', 'Timeout', 'Sleep', 'Task')
    widths = (6, 12, 10, 7, 7, 50)
    sout = ''
    for h, w in zip(headers, widths):
        sout += '%-*s ' % (w, h)
    sout += '\n'
    sout += ' '.join(w * '-' for w in widths)
    sout += '\n'
    timestamp = time.monotonic()
    for taskid in sorted(kernel._tasks):
        task = kernel._tasks.get(taskid)
        if task:
            timeout_remaining = format(
                (task.timeout - timestamp),
                '0.6f')[:7] if task.timeout else 'None'
            sleep_remaining = format(
                (task.sleep - timestamp),
                '0.6f')[:7] if task.sleep else 'None'

            sout += '%-*d %-*s %-*d %-*s %-*s %-*s\n' % (widths[0], taskid,
                                                         widths[1], task.state,
                                                         widths[2], task.cycles,
                                                         widths[3], timeout_remaining,
                                                         widths[4], sleep_remaining,
                                                         widths[5], task.name)
    out.write(sout)

# Implementation of the 'where' command
def where(taskid, kernel=None, out=sys.stdout):
    if kernel is None:
        kernel = meta._locals.kernel
    task = kernel._tasks.get(taskid)
    if task:
        out.write(task.traceback() + '\n')
    else:
        out.write('No task %d\n' % taskid)


# ----------------------------------------------------------------------
# Consistent job snapshots (the minimal ticket-facing task view)
#
# The 'ps' command above is a live table read for the engineer on
# duty (cycles, timeouts, sleeps).  The snapshot API below instead
# produces an immutable point-in-time view of the kernel task table.
# Each record copies the scalar identity/status of one *actual task
# instance* together with the stable identity of the TaskGroup that
# owns it at capture time.  The frozen records stay valid for later
# review even if the same-named task exits and a replacement instance
# is spawned in a different group between two reads.
#
# Collection only reads task attributes.  It never calls send() or
# throw() on the observed coroutines, so a snapshot cannot advance or
# perturb the monitored jobs.  Live stack inspection keeps using the
# existing where()/task.traceback() path.
# ----------------------------------------------------------------------

# One frozen row per task instance at one snapshot instant.
TaskView = namedtuple('TaskView', (
    'task_id',      # Kernel task instance id (unique per Task object)
    'name',         # Public task name (coroutine qualname; not unique)
    'state',        # Raw kernel scheduler state at capture
    'status',       # Coarse stable status: running/finished/failed/cancelled
    'group_id',     # Stable id (TaskGroup.gid) of the owning group, or None
    'group_name',   # Human label (TaskGroup.name) of the owning group, or None
    'parent_id',    # Parent task id (existing parent chain), or None
    'observed_at',  # monotonic-clock timestamp of the capture
))

_SNAP_HEADERS = ('Task', 'Name', 'Status', 'State', 'Group', 'Group name')
_SNAP_WIDTHS = (6, 26, 9, 12, 7, 24)


def _task_status(task):
    '''
    Derive the coarse, stable ticket status from task attributes only.
    This never inspects or advances the task coroutine.
    '''
    if not task.terminated:
        return 'running'
    exc = task._final_exc
    if isinstance(exc, CancelledError):
        return 'cancelled'
    if exc is not None:
        return 'failed'
    return 'finished'


class MonitorSnapshot(object):
    '''
    Immutable, consistent snapshot of a kernel's task table.

    ``records`` is a tuple of :class:`TaskView` value objects captured
    at ``taken_at``.  The records are plain copies, so later task exit,
    same-name rebuild, or group reassignment cannot change the
    attribution recorded here.
    '''

    def __init__(self, taken_at, records):
        self.taken_at = taken_at
        self.records = tuple(records)
        self._by_task_id = {record.task_id: record for record in self.records}

    def __len__(self):
        return len(self.records)

    def __iter__(self):
        return iter(self.records)

    def __contains__(self, task_id):
        return task_id in self._by_task_id

    def get(self, task_id):
        '''Return the TaskView for an instance id, or None if absent.'''
        return self._by_task_id.get(task_id)

    def for_name(self, name):
        '''Return all records carrying the given public task name.'''
        return tuple(record for record in self.records if record.name == name)

    def as_dict(self):
        '''Return a JSON-serializable ticket payload.'''
        return {
            'taken_at': self.taken_at,
            'tasks': [record._asdict() for record in self.records],
        }

    def render(self, out=sys.stdout):
        '''Render the snapshot as the monitor's minimal job view.'''
        return format_snapshot(self, out)


def snapshot(kernel=None):
    '''
    Capture a consistent snapshot of the tasks currently registered in
    the kernel's task table, correlating every actual task instance with
    the TaskGroup that owns it at that instant.

    The returned :class:`MonitorSnapshot` is a frozen value view: all
    identity, status and group fields are copied as scalars at one
    instant.  A task that has already terminated has been removed from
    the kernel table by the kernel itself; its terminal outcome is
    reported through scheduler activations (``Activation.terminated``)
    and remains frozen in any earlier snapshot that recorded it.

    This function only reads attributes; it never advances the observed
    coroutines.  Use :func:`where` for the live stack query.
    '''
    if kernel is None:
        kernel = meta._locals.kernel

    taken_at = time.monotonic()

    # The monitor UI thread reads while the kernel thread mutates the
    # task table.  Copying the sorted key set can race with an insert or
    # delete; retry the key copy if iteration observes a size change.
    while True:
        try:
            task_ids = sorted(kernel._tasks)
            break
        except RuntimeError:
            continue

    records = []
    for task_id in task_ids:
        task = kernel._tasks.get(task_id)
        if task is None:
            # The task was removed between the key copy and the lookup.
            continue
        group = task.taskgroup
        records.append(TaskView(
            task_id=task.id,
            name=task.name,
            state=task.state,
            status=_task_status(task),
            group_id=getattr(group, 'gid', None),
            group_name=getattr(group, 'name', None),
            parent_id=task.parentid,
            observed_at=taken_at,
        ))
    return MonitorSnapshot(taken_at, records)


def format_snapshot(snap, out=sys.stdout):
    '''
    Render a :class:`MonitorSnapshot` as the minimal monitor job view:
    one row per actual task instance with its owning-group identity.
    Returns the rendered text.
    '''
    sout = ''
    for header, width in zip(_SNAP_HEADERS, _SNAP_WIDTHS):
        sout += '%-*s ' % (width, header)
    sout += '\n'
    sout += ' '.join(width * '-' for width in _SNAP_WIDTHS)
    sout += '\n'
    for record in snap.records:
        name = record.name
        if len(name) > _SNAP_WIDTHS[1]:
            name = name[:_SNAP_WIDTHS[1] - 1] + '~'
        group_name = record.group_name or '-'
        if len(group_name) > _SNAP_WIDTHS[5]:
            group_name = group_name[:_SNAP_WIDTHS[5] - 1] + '~'
        group_id = '-' if record.group_id is None else record.group_id
        sout += '%-*d %-*s %-*s %-*s %-*s %-*s\n' % (
            _SNAP_WIDTHS[0], record.task_id,
            _SNAP_WIDTHS[1], name,
            _SNAP_WIDTHS[2], record.status,
            _SNAP_WIDTHS[3], record.state,
            _SNAP_WIDTHS[4], group_id,
            _SNAP_WIDTHS[5], group_name,
        )
    sout += 'Snapshot: %d task(s) at monotonic %.6f\n' % (
        len(snap.records), snap.taken_at)
    out.write(sout)
    return sout


class Monitor(object):
    '''
    Task monitor that runs concurrently to the curio kernel in a
    separate thread. This can watch the kernel and provide debugging.
    '''

    def __init__(self, kern, host=MONITOR_HOST, port=MONITOR_PORT):
        self.kernel = kern
        self.address = (host, port)
        self._closing = None
        self._ui_thread = None

    def close(self):
        if self._closing:
            self._closing.set()
        if self._ui_thread:
            self._ui_thread.join()

    def start(self):
        '''
        Function to start the monitor
        '''
        log.info('Starting Curio monitor at %s', self.address)
        self._closing = threading.Event()        
        self._ui_thread = threading.Thread(target=self.server, args=(), daemon=True)
        self._ui_thread.start()

    def server(self):
        '''
        Synchronous kernel for the monitor.  This runs in a separate thread
        from curio itself.
        '''
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, True)

        # set the timeout to prevent the server loop from
        # blocking indefinitaly on sock.accept()
        sock.settimeout(0.5)
        sock.bind(self.address)
        sock.listen(1)
        with sock:
            while not self._closing.is_set():
                try:
                    client, addr = sock.accept()
                    with client:
                        client.settimeout(0.5)
                        # This bit of magic is for reading lines of input while still allowing timeouts
                        # and the ability for the monitor to die when curio exits.  See Issue #108.
                        def readlines():
                            buffer = bytearray()
                            while not self._closing.is_set():
                                index = buffer.find(b'\n')
                                if index >= 0:
                                    line = buffer[:index + 1].decode('latin-1')
                                    del buffer[:index + 1]
                                    yield line
                                try:
                                    chunk = client.recv(1000)
                                    if not chunk:
                                        break
                                    buffer.extend(chunk)
                                except socket.timeout:
                                    pass

                        sout = client.makefile('w', encoding='latin-1')
                        self.interactive_loop(sout, readlines())
                        sout.close()
                except socket.timeout:
                    continue

    def interactive_loop(self, sout, input_lines):
        '''
        Main interactive loop of the monitor
        '''
        sout.write('\nCurio Monitor: %d tasks running\n' % len(self.kernel._tasks))
        sout.write('Type help for commands\n')
        while True:
            sout.write('curio > ')
            sout.flush()
            resp = next(input_lines, None)
            if not resp:
                return
            try:
                if resp.startswith('q'):
                    self.command_exit(sout)
                    return

                elif resp.startswith('pa'):
                    _, taskid_s = resp.split()
                    self.command_parents(sout, int(taskid_s))

                elif resp.startswith('jobs') or resp.startswith('snap'):
                    self.command_jobs(sout)

                elif resp.startswith('p'):
                    self.command_ps(sout)

                elif resp.startswith('exit'):
                    self.command_exit(sout)
                    return

                elif resp.startswith('w'):
                    _, taskid_s = resp.split()
                    self.command_where(sout, int(taskid_s))

                elif resp.startswith('h'):
                    self.command_help(sout)
                else:
                    sout.write('Unknown command. Type help.\n')
            except Exception as e:
                sout.write('Bad command. %s\n' % e)

    def command_help(self, sout):
        sout.write(
            '''Commands:
         ps               : Show task table
         jobs             : Show consistent snapshot of task instances and owning groups
         where taskid     : Show stack frames for a task
         parents taskid   : List task parents
         quit             : Leave the monitor
''')

    def command_ps(self, sout):
        ps(self.kernel, sout)

    def command_jobs(self, sout):
        format_snapshot(snapshot(self.kernel), sout)

    def command_where(self, sout, taskid):
        where(taskid, self.kernel, sout)

    def command_parents(self, sout, taskid):
        while taskid:
            task = self.kernel._tasks.get(taskid)
            if task:
                sout.write('%-6d %12s %s\n' % (task.id, task.state, task.name))
                taskid = task.parentid
            else:
                break

    def command_exit(self, sout):
        sout.write('Leaving monitor.\n')
        sout.flush()

def monitor_client(host, port):
    '''
    Client to connect to the monitor via a socket
    '''
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((host, port))
    def display(sock):
        while (chunk := sock.recv(1000)):
            sys.stdout.write(chunk.decode('utf-8'))
            sys.stdout.flush()
        os._exit(0)
    threading.Thread(target=display, args=[sock], daemon=True).start()
    while True:
        line = sys.stdin.readline()
        sock.sendall(line.encode('utf-8'))
    sock.close()

def main():
    parser = argparse.ArgumentParser("usage: python -m curio.monitor [options]")
    parser.add_argument("-H", "--host", dest="monitor_host",
                        default=MONITOR_HOST, type=str,
                        help="monitor host ip")

    parser.add_argument("-p", "--port", dest="monitor_port",
                        default=MONITOR_PORT, type=int,
                        help="monitor port number")
    args = parser.parse_args()
    monitor_client(args.monitor_host, args.monitor_port)


if __name__ == '__main__':
    main()
