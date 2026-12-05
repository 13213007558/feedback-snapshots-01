import time


class BaseSocket:
    upgrade_protocols = ['websocket']

    def __init__(self, server, sid):
        self.server = server
        self.sid = sid
        self.queue = self.server.create_queue()
        self.last_ping = time.time()
        self.connected = False
        self.upgrading = False
        self.upgraded = False
        self.closing = False
        self.closed = False
        self.session = {}
        # Optional public record of the cookie attributes actually written
        # for this session at handshake (resolved dynamic values only, no
        # cookie value). Used to clear the cookie with its original scope.
        self.cookie_record = None
