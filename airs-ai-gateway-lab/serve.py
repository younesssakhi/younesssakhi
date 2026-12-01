#!/usr/bin/env python3
"""Serve the AIRS Gateway Lab page and proxy /v1/* to the local AI Gateway.

Use it when the browser can't call the gateway directly (CORS errors) or
can't read the x-portkey-* response headers. Standard library only.

    python3 serve.py                      # page on http://localhost:8790
    python3 serve.py --port 9000 --upstream http://localhost:8787
"""
import argparse
import http.server
import os
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE = os.path.join(HERE, "airs-gateway-lab.html")
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never send localhost via a corporate proxy
HOP = {"connection", "keep-alive", "transfer-encoding", "content-encoding",
       "content-length", "host", "origin", "referer", "server", "date"}


def make_handler(upstream):
    class Handler(http.server.BaseHTTPRequestHandler):
        def _cors(self):
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Expose-Headers", "*")

        def do_OPTIONS(self):
            self.send_response(204)
            self._cors()
            self.end_headers()

        def do_GET(self):
            if self.path.split("?")[0] in ("/", "/index.html", "/airs-gateway-lab.html"):
                with open(PAGE, "rb") as f:
                    data = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            elif self.path.startswith("/v1/"):
                self._proxy(None)
            else:
                self.send_error(404)

        def do_POST(self):
            if not self.path.startswith("/v1/"):
                self.send_error(404)
                return
            n = int(self.headers.get("Content-Length") or 0)
            self._proxy(self.rfile.read(n) if n else b"")

        def _proxy(self, body):
            headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
            req = urllib.request.Request(upstream + self.path, data=body,
                                         headers=headers, method=self.command)
            try:
                resp = OPENER.open(req, timeout=120)
                status, rheaders, data = resp.status, resp.headers, resp.read()
            except urllib.error.HTTPError as e:  # 4xx/5xx and guardrail 446
                status, rheaders, data = e.code, e.headers, e.read()
            except Exception as e:  # gateway not running
                msg = f'{{"error":{{"message":"proxy could not reach {upstream}: {e}"}}}}'.encode()
                status, rheaders, data = 502, {}, msg
            self.send_response(status)
            for k, v in (rheaders.items() if rheaders else []):
                if k.lower() not in HOP and not k.lower().startswith("access-control-"):
                    self.send_header(k, v)
            self._cors()
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, fmt, *args):
            print("[lab]", self.address_string(), fmt % args)

    return Handler


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--port", type=int, default=8790)
    p.add_argument("--upstream", default="http://localhost:8787")
    a = p.parse_args()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", a.port), make_handler(a.upstream.rstrip("/")))
    print(f"AIRS Gateway Lab on http://localhost:{a.port}  ->  gateway {a.upstream}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
