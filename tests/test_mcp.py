import os
import socket
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import mcp  # noqa: E402
from tests.helpers import scratch_dir  # noqa: E402


class Upstream:
    """A UNIX-socket server that answers each connection with b"pong:" + what it read."""

    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.bind(path)
        self.sock.listen()
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                conn.sendall(b"pong:" + conn.recv(100))

    def close(self):
        self.sock.shutdown(socket.SHUT_RDWR)
        self.sock.close()


class Relay(unittest.TestCase):
    def setUp(self):
        root = scratch_dir(self)
        self.target, self.listen = os.path.join(root, "up.sock"), os.path.join(root, "mcp.sock")
        self.events = []
        self.relay = mcp.McpRelay(self.target, self.listen, lambda **e: self.events.append(e))
        self.relay.start()
        self.addCleanup(self.relay.stop)

    def ask(self, data=b"ping"):
        with socket.socket(socket.AF_UNIX) as c:
            c.settimeout(5)
            c.connect(self.listen)
            c.sendall(data)
            out = b""
            try:
                while chunk := c.recv(100):
                    out += chunk
            except ConnectionResetError:  # closed with our bytes unread
                pass
            return out

    def test_relays_bytes(self):
        up = Upstream(self.target)
        self.addCleanup(up.close)
        self.assertEqual(self.ask(), b"pong:ping")

    def test_missing_target_closes_and_logs(self):
        self.assertEqual(self.ask(), b"")
        self.assertEqual(self.events[0]["action"], "mcp-failed")

    def test_host_side_can_restart(self):
        up = Upstream(self.target)
        self.assertEqual(self.ask(), b"pong:ping")
        up.close()
        os.unlink(self.target)
        up = Upstream(self.target)
        self.addCleanup(up.close)
        self.assertEqual(self.ask(b"again"), b"pong:again")

    def test_failures_logged_capped(self):
        for _ in range(mcp.FAILED_LOG_MAX + 5):
            self.ask()
        self.assertEqual(len(self.events), mcp.FAILED_LOG_MAX)
