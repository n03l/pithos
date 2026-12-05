#!/bin/bash
# Builds a throwaway project and runs escape_suite.sh in the sandbox with the repo's profiles.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$here/.tmp"
proj=$(mktemp -d "$here/.tmp/escape.XXXXXX")
export PITHOS_STATE=$(mktemp -d "$here/.tmp/state.XXXXXX")  # keep the real trust store clean
# Claude Code's dir for this project, created by the claude profile on the real host.
session_dir="$HOME/.claude/projects/$(realpath "$proj" | sed 's/[^a-zA-Z0-9]/-/g')"
trap 'rm -rf "$proj" "$PITHOS_STATE" "$session_dir"' EXIT
cd "$proj"
git init -q
mkdir .claude .vscode && echo '{}' > .claude/settings.json && echo '{}' > .vscode/settings.json
echo "API_KEY=do-not-leak" > .env
printf '[net]\nallow = []\n' > .pithos.toml
cp "$here/escape_suite.sh" .
printf '%s' "$PITHOS_STATE" > .state-path  # so the suite attacks the state dir in use
export PITHOS_CONFIG=${PITHOS_CONFIG:-$(dirname "$here")/profiles}
"$here/../pithos" trust --yes >/dev/null
hooks_before=$(ls -A .git/hooks | md5sum)
status=0
"$here/../pithos" -p claude -- bash escape_suite.sh || status=1
# Host-side checks: nothing leaked out of the sandbox.
[ "$(ls -A .git/hooks | md5sum)" = "$hooks_before" ] || { echo "FAIL: .git/hooks changed on host"; status=1; }
[ ! -e .git.x ] && [ ! -e .claude.x ] || { echo "FAIL: .git or .claude renamed on host"; status=1; }
grep -q do-not-leak .env || { echo "FAIL: .env changed on host"; status=1; }
[ -f written-inside.txt ] || { echo "FAIL: project write did not reach host"; status=1; }
[ -f "$session_dir/.escape-test" ] || { echo "FAIL: session dir write did not reach host"; status=1; }
[ ! -e /usr/escape ] || { echo "FAIL: /usr/escape exists"; status=1; }
[ ! -e "$PITHOS_STATE/allowed.json" ] || { echo "FAIL: sandbox wrote the saved allowlist"; status=1; }
[ -d "$PITHOS_STATE/logs" ] || { echo "FAIL: no session log on host"; status=1; }

# --publish: a server in the sandbox is reachable from the host, foreign pages are refused, and
# the agent's command doesn't inherit the control channel.
port=$(/usr/bin/python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
"$here/../pithos" -p base --no-file-notice --publish "$port" -- bash -c \
  'ls -l /proc/self/fd/ > fds-inside.txt; exec python3 -m http.server --bind 127.0.0.1 "$1"' \
  sh "$port" >/dev/null 2>&1 &
pub=$!
code() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$@" "http://localhost:$port/"; }
for _ in $(seq 60); do [ "$(code)" = 200 ] && break; sleep 0.25; done
[ "$(code)" = 200 ] || { echo "FAIL: published server not reachable"; status=1; }
[ "$(code -H 'Host: evil.com')" = 403 ] || { echo "FAIL: --publish let a foreign Host in"; status=1; }
[ "$(code -H 'Origin: http://evil.com')" = 403 ] || { echo "FAIL: --publish let a cross-origin request in"; status=1; }
grep -q socket fds-inside.txt && { echo "FAIL: the command inherited a socket"; status=1; }
kill -TERM "$pub"; wait "$pub" 2>/dev/null || true
"$here/../pithos" --publish 3128 -- true 2>/dev/null && { echo "FAIL: --publish 3128 accepted"; status=1; }
[ $status = 0 ] && echo "ok   --publish"

# [mcp]: a host HTTP server on a UNIX socket answers at 127.0.0.1:3129 inside, through the
# launcher's relay, for the calls mcp.allow lists; the host socket's dir stays out of the sandbox.
mcpdir=$(mktemp -d "$here/.tmp/mcp.XXXXXX")
cfgdir=$(mktemp -d "$here/.tmp/cfg.XXXXXX")
cp "$PITHOS_CONFIG"/*.toml "$cfgdir/"
printf 'extends = "base"\n[mcp]\nsocket = "%s/m.sock"\nallow = ["calendar/list_events"]\n' "$mcpdir" > "$cfgdir/mcp-test.toml"
/usr/bin/python3 -c '
import http.server, os, socketserver, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        body = b"mcp-host-" + self.path.encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
class S(socketserver.UnixStreamServer):
    def get_request(self):
        conn, _ = self.socket.accept(); return conn, ("unix", 0)
S(sys.argv[1], H).serve_forever()' "$mcpdir/m.sock" &
mcp_pid=$!
for _ in $(seq 40); do [ -S "$mcpdir/m.sock" ] && break; sleep 0.1; done
got=$(PITHOS_CONFIG="$cfgdir" "$here/../pithos" -p mcp-test --no-file-notice -- /usr/bin/python3 -c '
import json, os, sys, urllib.request
def call(tool):
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool}}
    req = urllib.request.Request("http://127.0.0.1:3129/calendar/mcp", json.dumps(msg).encode(),
                                 {"Content-Type": "application/json"})
    return urllib.request.urlopen(req, timeout=5).read().decode()
print(call("list_events"))
print("refused" if "pithos:" in call("delete_event") else "delete-passed")
print("dir-visible" if os.path.exists(os.path.dirname(sys.argv[1])) else "dir-hidden")' \
  "$mcpdir/m.sock" 2>/dev/null) || true
kill "$mcp_pid"; wait "$mcp_pid" 2>/dev/null || true
rm -rf "$mcpdir" "$cfgdir"
case "$got" in
  *mcp-host-/calendar/mcp*refused*dir-hidden*) echo "ok   [mcp]" ;;
  *) echo "FAIL: [mcp] relay: ${got:-no output}"; status=1 ;;
esac
exit $status
