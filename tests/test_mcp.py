import json
import os
import socket
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import mcp  # noqa: E402
from config import ConfigError, parse_mcp_rules  # noqa: E402
from tests.helpers import scratch_dir  # noqa: E402

CAL = "club@group.calendar.google.com"
RULES = parse_mcp_rules(["calendar/list_*", f"calendar/create_event calendar_id={CAL}",
                         "mail/send to=me@example.com"])
REPLY = (b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n"
         b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n")


def post(msg, path="/calendar/mcp", extra=""):
    body = msg if isinstance(msg, bytes) else json.dumps(msg).encode()
    return (f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1:3129\r\nContent-Type: application/json\r\n"
            f"{extra}Content-Length: {len(body)}\r\n\r\n").encode() + body


def call(tool, **args):
    return post({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                 "params": {"name": tool, "arguments": args}})


class Upstream:
    """Records every byte each connection sends; answers REPLY once the client is done."""

    def __init__(self, path):
        self.received = []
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
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        data = b""
        with conn:
            try:
                while chunk := conn.recv(65536):
                    data += chunk
                conn.sendall(REPLY)
            except OSError:
                pass
        self.received.append(data)

    def close(self):
        self.sock.shutdown(socket.SHUT_RDWR)
        self.sock.close()


class Relay(unittest.TestCase):
    def setUp(self):
        root = scratch_dir(self)
        self.target, self.listen = os.path.join(root, "up.sock"), os.path.join(root, "mcp.sock")
        self.events = []
        self.relay = mcp.McpRelay(self.target, self.listen, lambda **e: self.events.append(e),
                                  RULES)
        self.relay.start()
        self.addCleanup(self.relay.stop)

    def upstream(self):
        if os.path.exists(self.target):
            os.unlink(self.target)  # a new one per subtest; the relay connects by path
        up = Upstream(self.target)
        self.addCleanup(up.close)
        return up

    def send(self, data):
        with socket.socket(socket.AF_UNIX) as c:
            c.settimeout(5)
            c.connect(self.listen)
            c.sendall(data)
            c.shutdown(socket.SHUT_WR)
            out = b""
            try:
                while chunk := c.recv(65536):
                    out += chunk
            except ConnectionResetError:
                pass
            return out

    def upstream_got(self, up):
        for _ in range(100):
            if up.received:
                return up.received[0]
            time.sleep(0.02)
        self.fail("upstream saw no connection")

    def assert_refused(self, data, rpc=True):
        up = self.upstream()
        out = self.send(data)
        self.assertEqual(self.upstream_got(up), b"")
        if rpc:
            body = json.loads(out.split(b"\r\n\r\n", 1)[1])
            self.assertEqual(body["error"]["code"], mcp.REFUSED_CODE)
            self.assertIn("pithos", body["error"]["message"])
        else:
            self.assertTrue(out.startswith(b"HTTP/1.1 4"), out)
        return out

    # -- allowed ---------------------------------------------------------------

    def test_allowed_call_forwarded_byte_for_byte_and_reply_unchanged(self):
        up = self.upstream()
        req = call("create_event", calendar_id=CAL, title="x")
        self.assertEqual(self.send(req), REPLY)
        self.assertEqual(self.upstream_got(up), req)
        self.assertIn({"action": "mcp-call", "server": "calendar", "tool": "create_event",
                       "allowed": True}, self.events)

    def test_tool_glob_and_protocol_methods_pass(self):
        up = self.upstream()
        reqs = [post({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                post({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                post({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
                call("list_events", calendar_id="anything@example.com"),
                b"GET /calendar/mcp HTTP/1.1\r\nHost: x\r\n\r\n",
                b"DELETE /calendar/mcp HTTP/1.1\r\nHost: x\r\n\r\n"]
        self.assertEqual(self.send(b"".join(reqs)), REPLY)
        self.assertEqual(self.upstream_got(up), b"".join(reqs))

    def test_body_split_across_packets(self):
        up = self.upstream()
        req = call("list_calendars")
        with socket.socket(socket.AF_UNIX) as c:
            c.connect(self.listen)
            for i in range(0, len(req), 7):
                c.sendall(req[i:i + 7])
                time.sleep(0.001)
            c.shutdown(socket.SHUT_WR)
            while c.recv(65536):
                pass
        self.assertEqual(self.upstream_got(up), req)

    def test_host_side_can_restart(self):
        up = Upstream(self.target)
        self.assertEqual(self.send(call("list_events")), REPLY)
        up.close()
        os.unlink(self.target)
        self.upstream()
        self.assertEqual(self.send(call("list_events")), REPLY)

    # -- refused by the rules ---------------------------------------------------

    def test_unlisted_tool(self):
        out = self.assert_refused(call("delete_event", calendar_id=CAL))
        self.assertEqual(json.loads(out.split(b"\r\n\r\n", 1)[1])["id"], 7)
        self.assertIn({"action": "mcp-call", "server": "calendar", "tool": "delete_event",
                       "allowed": False}, self.events)

    def test_argument_conditions(self):
        cases = {"other calendar": {"calendar_id": "primary"},
                 "missing (server default)": {},
                 "number": {"calendar_id": 1},
                 "list": {"calendar_id": [CAL]},
                 "case": {"calendar_id": CAL.upper()}}
        for why, args in cases.items():
            with self.subTest(why=why):
                self.assert_refused(call("create_event", **args))

    def test_rule_for_another_server_does_not_apply(self):
        self.assert_refused(post({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                  "params": {"name": "send", "arguments": {"to": "me@example.com"}}},
                                 path="/calendar/mcp"))
        self.assert_refused(call("create_event", calendar_id=CAL)
                            .replace(b"/calendar/mcp", b"/mail/mcp"))

    def test_refused_after_an_allowed_one_on_the_same_connection(self):
        up = self.upstream()
        ok = call("list_events")
        self.send(ok + call("delete_event", calendar_id=CAL))
        self.assertEqual(self.upstream_got(up), ok)

    def test_no_rules_means_no_calls(self):
        self.relay.rules = []
        self.assert_refused(call("list_events"))

    # -- refused: anything ambiguous ---------------------------------------------

    def test_other_methods_and_shapes(self):
        cases = {
            "resources": post({"jsonrpc": "2.0", "id": 1, "method": "resources/read",
                               "params": {"uri": "file:///etc/passwd"}}),
            "batch": post([json.loads(call("list_events").split(b"\r\n\r\n")[1])]),
            "duplicate key": post(b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":'
                                  b'{"name":"list_events","name":"delete_event"}}'),
            "duplicate argument": post(b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":'
                                       b'{"name":"create_event","arguments":{"calendar_id":"'
                                       + CAL.encode() + b'","calendar_id":"primary"}}}'),
            "bad json": post(b"{not json"),
            "NaN": post(b'{"jsonrpc":"2.0","id":NaN,"method":"tools/list"}'),
            "not utf-8": post(b'{"method":"\xff"}'),
            "arguments not an object": post({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                             "params": {"name": "list_events", "arguments": []}}),
        }
        for why, data in cases.items():
            with self.subTest(why=why):
                self.assert_refused(data)

    def test_smuggling_and_malformed_heads(self):
        body = call("list_events").split(b"\r\n\r\n", 1)[1]
        hidden = call("delete_event", calendar_id=CAL)
        start = b"POST /calendar/mcp HTTP/1.1\r\nHost: x\r\n"
        cases = {
            "chunked": start + b"Transfer-Encoding: chunked\r\n\r\n" + hidden,
            "chunked and length": start + b"Content-Length: %d\r\nTransfer-Encoding: chunked\r\n\r\n"
                                  % len(body) + body,
            "two lengths": start + b"Content-Length: %d\r\nContent-Length: 0\r\n\r\n" % len(body) + body,
            "list length": start + b"Content-Length: 5, 5\r\n\r\n" + body,
            "signed length": start + b"Content-Length: +%d\r\n\r\n" % len(body) + body,
            "no length": start + b"\r\n" + body,
            "bare LF": start + b"Content-Length: %d\nX: y\r\n\r\n" % len(body) + body,
            "bare LF end": start + b"X: y\n\n" + hidden,
            "obs-fold": start + b"Content-Length: %d\r\n x\r\n\r\n" % len(body) + body,
            "space before colon": start + b"Content-Length : %d\r\n\r\n" % len(body) + body,
            "high byte": start + b"X: \xff\r\nContent-Length: %d\r\n\r\n" % len(body) + body,
            "HTTP/1.0": b"POST /calendar/mcp HTTP/1.0\r\nContent-Length: %d\r\n\r\n" % len(body) + body,
            "PUT": b"PUT /calendar/mcp HTTP/1.1\r\nContent-Length: %d\r\n\r\n" % len(body) + body,
            "GET with body": b"GET /calendar/mcp HTTP/1.1\r\nContent-Length: %d\r\n\r\n" % len(body) + body,
            "too large": start + b"Content-Length: %d\r\n\r\n" % (mcp.BODY_LIMIT + 1),
            "huge head": start + b"X: " + b"a" * (mcp.HEAD_LIMIT + 10) + b"\r\n\r\n",
        }
        for why, data in cases.items():
            with self.subTest(why=why):
                self.assert_refused(data, rpc=False)


class Rules(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(parse_mcp_rules(["cal/list_*", "cal/create calendar_id='a b' x="]),
                         [("cal", "list_*", {}), ("cal", "create", {"calendar_id": "a b", "x": ""})])

    def test_bad_entries(self):
        for entry in ("", "calendar", "/tool", "cal/", "cal/a/b", "cal/t[x]", "c al/t",
                      "cal/t key", "cal/t 1x=y", "cal/t a=1 a=2", "cal/t 'unclosed",
                      "cal/t <img src=x onerror=alert(1)>"):
            with self.subTest(entry=entry), self.assertRaises(ConfigError):
                parse_mcp_rules([entry])
