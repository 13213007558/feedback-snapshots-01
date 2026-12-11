"""Dependency-free helpers for the metrics-switch black-box scenario."""

import json
import math
import os
import socket
import threading
import time


def p99(samples):
    if not samples:
        return 0.0
    ordered = sorted(samples)
    return ordered[min(len(ordered) - 1, math.ceil(0.99 * len(ordered)) - 1)]


def free_port(host='127.0.0.1'):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return sock.getsockname()[1]


def wait_port(host, port, timeout=15.0):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.3):
                return True
        except OSError as exc:
            last = exc
            time.sleep(0.05)
    raise RuntimeError(f'port {host}:{port} not ready: {last}')


def port_refused(host, port, timeout=1.0):
    """Return True once nothing accepts on the port (connection refused/timeout)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.2):
                return False
        except ConnectionRefusedError:
            return True
        except OSError:
            time.sleep(0.02)
    return False


def http_request(host, port, path='/', method='GET', body=None, timeout=5.0,
                read_body=True, headers=None, sock=None, close=True):
    """Minimal HTTP/1.1 request; returns (status, headers, body, socket)."""
    own = sock is None
    sock = sock or socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        payload = body if isinstance(body, bytes) else (body or b'')
        conn = 'close' if close else 'keep-alive'
        head = f'{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: {conn}\r\n'
        if payload:
            head += f'Content-Length: {len(payload)}\r\n'
        if headers:
            for key, value in headers.items():
                head += f'{key}: {value}\r\n'
        head += '\r\n'
        sock.sendall(head.encode() + payload)

        buf = b''
        while b'\r\n\r\n' not in buf:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf += chunk
        head_bytes, _, rest = buf.partition(b'\r\n\r\n')
        lines = head_bytes.split(b'\r\n')
        status_line = lines[0].decode('latin1') if lines else ''
        parts = status_line.split(' ', 2)
        status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
        resp_headers = {}
        for line in lines[1:]:
            if b':' in line:
                key, value = line.split(b':', 1)
                resp_headers[key.decode('latin1').lower()] = value.strip().decode('latin1')
        data = rest
        if read_body:
            length = resp_headers.get('content-length')
            if length is not None:
                need = int(length)
                while len(data) < need:
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                data = data[:need]
            elif resp_headers.get('transfer-encoding', '').lower() == 'chunked':
                data = _read_chunked(sock, data)
        return status, resp_headers, data, sock
    finally:
        if own and close:
            try:
                sock.close()
            except OSError:
                pass


def keepalive_request(sock, host, port, path='/ping', timeout=5.0):
    """Issue one request on an existing keep-alive socket and read one response."""
    return http_request(host, port, path, timeout=timeout, sock=sock, close=False)


def _read_chunked(sock, initial):
    data = initial
    out = b''
    while True:
        while b'\r\n' not in data:
            chunk = sock.recv(65536)
            if not chunk:
                return out
            data += chunk
        size_line, _, data = data.partition(b'\r\n')
        size = int(size_line.split(b';')[0], 16)
        if size == 0:
            return out
        while len(data) < size + 2:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
        out += data[:size]
        data = data[size + 2:]


def get_json(host, port, path, timeout=5.0):
    status, _, body, _ = http_request(host, port, path, timeout=timeout)
    return status, json.loads(body.decode())


class BlockingMetricsReceiver:
    """A scraper whose scrape gets stuck on the server side.

    With ``trickle`` the client drains the response one byte at a time, so the
    exporter's response writes stay backpressured for the whole hold window;
    the connection remains open and counts as an active scrape.
    """

    def __init__(self, host, port, path='/metrics', trickle=True, trickle_interval=0.05):
        self.host = host
        self.port = port
        self.trickle = trickle
        self._stop = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
        self.sock.settimeout(2.0)
        self.sock.connect((host, port))
        self.sock.sendall(
            f'GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\n'
            'Accept: text/plain\r\nConnection: keep-alive\r\n\r\n'.encode()
        )
        buf = b''
        while b'\r\n\r\n' not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        self.header_bytes = buf.split(b'\r\n\r\n', 1)[0]
        self.opened_at = time.monotonic()
        self._drainer = None
        if trickle:
            self._drainer = threading.Thread(target=self._trickle_loop, daemon=True)
            self._drainer.start()

    def _trickle_loop(self):
        while not self._stop.is_set():
            try:
                chunk = self.sock.recv(1)
                if not chunk:
                    return
            except OSError:
                return
            self._stop.wait(0.02)

    def close(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        if self._drainer is not None:
            self._drainer.join(timeout=1.0)


def _tcp_listen_ports():
    inode_to_port = {}
    for table in ('/proc/net/tcp', '/proc/net/tcp6'):
        try:
            with open(table) as handle:
                lines = handle.read().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            cols = line.split()
            if cols[3] != '0A':  # LISTEN
                continue
            local = cols[1]
            inode = cols[9]
            port = int(local.rsplit(':', 1)[1], 16)
            inode_to_port[inode] = port
    return inode_to_port


def listener_fds(pid):
    """Map fd -> {inode, listen_port} for socket fds of one process."""
    inode_to_port = _tcp_listen_ports()
    result = {}
    fd_dir = f'/proc/{pid}/fd'
    try:
        fds = os.listdir(fd_dir)
    except OSError:
        return result
    for fd in fds:
        try:
            target = os.readlink(f'{fd_dir}/{fd}')
        except OSError:
            continue
        if target.startswith('socket:['):
            inode = target[len('socket:['):-1]
            result[int(fd)] = {'inode': inode, 'listen_port': inode_to_port.get(inode)}
    return result


def descendant_pids(pid):
    """All descendant PIDs (business workers live in child processes in CLI mode)."""
    children = {}
    try:
        for name in os.listdir('/proc'):
            if not name.isdigit():
                continue
            try:
                with open(f'/proc/{name}/stat') as handle:
                    stat = handle.read()
                # comm may contain spaces/parens; ppid is field 4 after the comm ')'
                rest = stat[stat.rfind(')') + 2:].split()
                ppid = int(rest[1])
                children[int(name)] = ppid
            except (OSError, ValueError, IndexError):
                continue
    except OSError:
        return []
    result = []
    frontier = [int(pid)]
    seen = set()
    while frontier:
        parent = frontier.pop()
        for child, ppid in children.items():
            if ppid == parent and child not in seen:
                seen.add(child)
                result.append(child)
                frontier.append(child)
    return result


def listening_ports_tree(pid):
    """Listening TCP ports owned by pid or any of its descendants."""
    ports = set()
    owners = {pid: listener_fds(pid)}
    for child in descendant_pids(pid):
        owners[child] = listener_fds(child)
    for proc_pid, fds in owners.items():
        for info in fds.values():
            if info['listen_port'] is not None:
                ports.add(info['listen_port'])
    return sorted(ports), owners


descendants_pids = descendant_pids


def report(**fields):
    print('SCENARIO_REPORT ' + json.dumps(fields, ensure_ascii=False, sort_keys=True, default=str), flush=True)
