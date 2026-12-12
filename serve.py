#!/usr/bin/env python3
"""SentinelX static dev server.

Same as `python3 -m http.server` but with explicit cache headers:
  * HTML is never cached (no-store) — you always get the current markup.
  * JS/CSS/assets must revalidate (no-cache) — combined with the ?v= version
    query on every asset reference, a plain reload always picks up changes.
Plain http.server sends no Cache-Control at all, which lets browsers serve
stale copies from their heuristic cache — the source of every
"I don't see my changes" moment.

Usage:  python3 serve.py [port]      (default 8741, localhost only)
"""
import socket
import sys
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote


class NoStaleHandler(SimpleHTTPRequestHandler):
    def send_head(self):
        # Never serve dotfiles/dirs (.git, .env, .claude) or the backend source.
        parts = unquote(self.path.split("?")[0].split("#")[0]).replace("\\", "/").strip("/").split("/")
        if any(p.startswith(".") for p in parts) or parts[0] == "backend":
            self.send_error(404)
            return None
        return super().send_head()

    def end_headers(self):
        if self.path in ("/", "") or self.path.split("?")[0].endswith(".html"):
            self.send_header("Cache-Control", "no-store")
        else:
            self.send_header("Cache-Control", "no-cache")
        super().end_headers()

    def log_message(self, fmt, *args):  # quieter: one line, no timestamps
        sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))


class V6Server(ThreadingHTTPServer):
    address_family = socket.AF_INET6


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8741
    # Loopback only (never the LAN). Browsers resolve "localhost" to either
    # 127.0.0.1 or ::1, so listen on both.
    servers = [ThreadingHTTPServer(("127.0.0.1", port), NoStaleHandler)]
    try:
        servers.append(V6Server(("::1", port), NoStaleHandler))
    except OSError:
        pass  # no IPv6 loopback on this machine
    for srv in servers[1:]:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"SentinelX frontend on http://localhost:{port}")
    servers[0].serve_forever()
