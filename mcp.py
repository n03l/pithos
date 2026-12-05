# SPDX-License-Identifier: GPL-3.0-or-later
"""[mcp]: the sandbox reaches the user's MCP servers on the host through one socket.

The launcher listens on mcp.sock in the runtime dir (bound alone, read-only, into the sandbox;
bridge.py serves it at 127.0.0.1:MCP_PORT) and relays each connection to the socket the profile
names. It connects anew each time, so the host side can restart during a session. Only bytes
cross; the MCP servers and their credentials stay on the host.
"""

import socket
import threading

from publish import relay

CONNECTIONS_MAX = 64
FAILED_LOG_MAX = 20


class McpRelay:
    def __init__(self, target, socket_path, log=None):
        self.target, self.socket_path = target, socket_path
        self.log = log or (lambda **event: None)
        self.lock = threading.Lock()
        self.open = set()
        self.failed = 0
        self.unix = None

    def start(self):
        self.unix = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.unix.bind(self.socket_path)
        self.unix.listen(CONNECTIONS_MAX)
        threading.Thread(target=self._accept, name="pithos-mcp", daemon=True).start()

    def stop(self):
        with self.lock:
            socks = [self.unix, *self.open] if self.unix else list(self.open)
        for sock in socks:
            try:
                sock.shutdown(socket.SHUT_RDWR)  # close() alone doesn't wake accept() or recv()
            except OSError:
                pass
        if self.unix:
            self.unix.close()

    def _accept(self):
        while True:
            try:
                conn, _ = self.unix.accept()
            except OSError:
                return
            with self.lock:
                full = len(self.open) >= CONNECTIONS_MAX
                if not full:
                    self.open.add(conn)
            if full:
                conn.close()
                continue
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            try:
                upstream.connect(self.target)
            except OSError as e:
                with self.lock:
                    self.failed += 1
                    logged = self.failed <= FAILED_LOG_MAX
                if logged:
                    self.log(action="mcp-failed", reason=e.strerror or str(e))
                return
            relay(conn, upstream)
        finally:
            with self.lock:
                self.open.discard(conn)
            upstream.close()
            conn.close()
