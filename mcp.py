# SPDX-License-Identifier: GPL-3.0-or-later
"""[mcp]: the sandbox reaches the user's MCP servers on the host through one socket.

The launcher listens on mcp.sock in the runtime dir (bound alone, read-only, into the sandbox;
bridge.py serves it at 127.0.0.1:MCP_PORT) and relays each connection to the socket the profile
names. It connects anew each time, so the host side can restart during a session. Only bytes
cross; the MCP servers and their credentials stay on the host.

Requests from the sandbox are parsed strictly (HTTP/1.1, one JSON-RPC object per POST) and
checked against mcp.allow before any byte of them is sent on: the relay and the server must
read the same requests, or a hidden one could slip past the rules. Anything ambiguous is
refused, and a refusal closes the connection, so it can't interleave with a server reply.
Replies from the host pass unchanged.
"""

import fnmatch
import json
import re
import socket
import threading
import time

from publish import HEAD_LIMIT, _pump

CONNECTIONS_MAX = 64
FAILED_LOG_MAX = 20
BODY_LIMIT = 1 << 20
READ_TIMEOUT = 10  # for the rest of a request once its first byte arrived
REQUEST_LINE = re.compile(r"(GET|POST|DELETE) (/[!-~]*) HTTP/1\.1")
TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
VALUE = re.compile(r"[\t -~]*")
LENGTH = re.compile(r"[0-9]{1,7}")
PASS_METHODS = ("initialize", "ping", "tools/list")
REFUSED_CODE = -32001


class Refused(Exception):
    def __init__(self, reason, status=400, rpc_id=None, rpc=False, tool=None):
        super().__init__(reason)
        self.reason, self.status, self.rpc_id, self.rpc = reason, status, rpc_id, rpc
        self.tool = tool  # set when a tools/call was refused by the rules


def rule_allows(rules, server, tool, args):
    """A rule matches when server and tool match and each KEY is a string argument equal to
    VALUE; a missing argument doesn't match, so a server-side default can't be reached."""
    return any(s == server and fnmatch.fnmatchcase(tool, t)
               and all(isinstance(args.get(k), str) and args[k] == v for k, v in cond.items())
               for s, t, cond in rules)


def parse_head(head):
    """(method, path, length) of a request head (without its blank line), or Refused."""
    text = head.decode("latin-1")
    lines = text.split("\r\n")
    if any("\r" in line or "\n" in line for line in lines):
        raise Refused("bare CR or LF in the request head")
    m = REQUEST_LINE.fullmatch(lines[0])
    if not m:
        raise Refused("only GET, POST and DELETE with HTTP/1.1", 405)
    headers = {}
    for line in lines[1:]:
        name, colon, value = line.partition(":")
        if not colon or not TOKEN.fullmatch(name) or not VALUE.fullmatch(value):
            raise Refused("malformed header line")  # obs-fold starts with a space: no token
        headers.setdefault(name.lower(), []).append(value.strip(" \t"))
    if "transfer-encoding" in headers:
        raise Refused("Transfer-Encoding is not accepted; send Content-Length", 411)
    lengths = headers.get("content-length", [])
    if len(lengths) > 1 or lengths and not LENGTH.fullmatch(lengths[0]):
        raise Refused("one plain Content-Length is required")
    length = int(lengths[0]) if lengths else 0
    if m[1] == "POST" and not lengths:
        raise Refused("POST needs Content-Length", 411)
    if m[1] != "POST" and length:
        raise Refused(f"{m[1]} must not have a body")
    if length > BODY_LIMIT:
        raise Refused("request body too large", 413)
    return m[1], m[2], length


def _unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _no_constant(name):
    raise ValueError(f"{name} is not JSON")


def check_message(body, server, rules):
    """(tool or None) for a JSON-RPC message the rules allow, else Refused."""
    try:
        msg = json.loads(body.decode("utf-8"), object_pairs_hook=_unique,
                         parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise Refused("the body is not one JSON object", rpc=True)
    if not isinstance(msg, dict):
        raise Refused("send one JSON-RPC message per request (no batches)", rpc=True)
    rpc_id = msg.get("id") if isinstance(msg.get("id"), (str, int)) else None
    method = msg.get("method")
    if method is None and ("result" in msg or "error" in msg):
        return None  # the client answering a request from the server
    if not isinstance(method, str):
        raise Refused("missing method", rpc_id=rpc_id, rpc=True)
    if method in PASS_METHODS or method.startswith("notifications/"):
        return None
    if method != "tools/call":
        raise Refused(f"{method[:64]} is not allowed through pithos", rpc_id=rpc_id, rpc=True)
    params = msg.get("params")
    params = params if isinstance(params, dict) else {}
    tool, args = params.get("name"), params.get("arguments", {})
    if not isinstance(tool, str) or not isinstance(args, dict):
        raise Refused("tools/call needs a name and an arguments object", rpc_id=rpc_id, rpc=True)
    if not rule_allows(rules, server, tool, args):
        raise Refused(f"{server}/{tool[:64]} with these arguments is not allowed by the MCP "
                      f"rules of this sandbox (mcp.allow)", rpc_id=rpc_id, rpc=True, tool=tool)
    return tool


def refusal_bytes(refused):
    if refused.rpc:
        status, ctype = "200 OK", "application/json"
        body = json.dumps({"jsonrpc": "2.0", "id": refused.rpc_id,
                           "error": {"code": REFUSED_CODE, "message": f"pithos: {refused.reason}"}})
    else:
        status, ctype = f"{refused.status} Refused", "text/plain"
        body = f"pithos: {refused.reason}\n"
    body = body.encode()
    return (f"HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n").encode() + body


class _Reader:
    def __init__(self, sock):
        self.sock, self.buf = sock, b""

    def _recv(self, deadline):
        left = deadline - time.monotonic() if deadline else None
        if left is not None and left <= 0:
            raise socket.timeout
        self.sock.settimeout(left)
        chunk = self.sock.recv(65536)
        if not chunk:
            raise ConnectionError
        self.buf += chunk

    def head(self):
        """The next request head with its blank line, or None when the client is done. An idle
        keep-alive connection may wait; a started request must finish within READ_TIMEOUT."""
        if not self.buf:
            try:
                self._recv(None)
            except ConnectionError:
                return None
        deadline = time.monotonic() + READ_TIMEOUT
        while b"\r\n\r\n" not in self.buf:
            if len(self.buf) > HEAD_LIMIT:
                raise Refused("request head too large", 431)
            self._recv(deadline)
        end = self.buf.index(b"\r\n\r\n") + 4
        if end > HEAD_LIMIT:
            raise Refused("request head too large", 431)
        head, self.buf = self.buf[:end], self.buf[end:]
        return head

    def exactly(self, n):
        deadline = time.monotonic() + READ_TIMEOUT
        while len(self.buf) < n:
            self._recv(deadline)
        data, self.buf = self.buf[:n], self.buf[n:]
        return data


class McpRelay:
    def __init__(self, target, socket_path, log=None, rules=()):
        self.target, self.socket_path, self.rules = target, socket_path, list(rules)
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

    def _note_failure(self, **event):
        with self.lock:
            self.failed += 1
            logged = self.failed <= FAILED_LOG_MAX
        if logged:
            self.log(**event)

    def _serve(self, conn):
        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        replies = None
        try:
            try:
                upstream.connect(self.target)
            except OSError as e:
                self._note_failure(action="mcp-failed", reason=e.strerror or str(e))
                return
            with self.lock:
                self.open.add(upstream)  # so stop() wakes the reply pump too
            replies = threading.Thread(target=_pump, args=(upstream, conn), daemon=True)
            replies.start()
            if self._requests(conn, upstream):
                replies.join()  # the client is done sending: let the last reply finish
        except OSError:
            pass
        finally:
            with self.lock:
                self.open.discard(conn)
                self.open.discard(upstream)
            for sock in (upstream, conn):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            if replies:
                replies.join(timeout=5)
            upstream.close()
            conn.close()

    def _requests(self, conn, upstream):
        """Forward allowed requests. True when the client is done; False after a refusal
        (answered here) or a broken request."""
        reader = _Reader(conn)
        while True:
            server = tool = None
            try:
                head = reader.head()
                if head is None:
                    try:
                        upstream.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    return True
                method, path, length = parse_head(head[:-4])
                body = reader.exactly(length)
                server = path[1:].split("?", 1)[0].split("/", 1)[0]
                if method == "POST":
                    tool = check_message(body, server, self.rules)
            except Refused as refused:
                if refused.tool is not None:
                    self.log(action="mcp-call", server=server[:64], tool=refused.tool[:64],
                             allowed=False)
                else:
                    self._note_failure(action="mcp-refused", reason=refused.reason)
                conn.sendall(refusal_bytes(refused))
                return False
            except (ConnectionError, socket.timeout):
                return False
            if tool is not None:
                self.log(action="mcp-call", server=server[:64], tool=tool[:64], allowed=True)
            upstream.sendall(head + body)
