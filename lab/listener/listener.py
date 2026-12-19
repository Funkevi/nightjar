"""Remote end for lab scenarios.

:4444  shell catcher - sends a harmless "id; exit", logs what comes back.
:3333  fake mining pool - answers one JSON-RPC line, then idles until the
       client disconnects. No real protocol, no work is handed out.
:8000  HTTP - serves a one-line script ("echo hello from the lab") for
       download-and-pipe-to-shell scenarios.
"""
import http.server
import socket
import threading


class Script(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"echo hello from the lab\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def shell_catcher(conn, addr):
    with conn:
        conn.settimeout(5)
        try:
            conn.sendall(b"id\nexit\n")
            data = conn.recv(4096)
            print(f"[4444] {addr[0]} -> {data[:120]!r}", flush=True)
        except OSError:
            pass


def fake_pool(conn, addr):
    with conn:
        conn.settimeout(120)
        try:
            line = conn.recv(4096)
            print(f"[3333] {addr[0]} -> {line[:120]!r}", flush=True)
            conn.sendall(b'{"id":1,"result":{"status":"OK"},"error":null}\n')
            while conn.recv(4096):
                pass
        except OSError:
            pass


def serve(port, handler):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(16)
    while True:
        c, a = s.accept()
        threading.Thread(target=handler, args=(c, a), daemon=True).start()


if __name__ == "__main__":
    threading.Thread(target=serve, args=(3333, fake_pool), daemon=True).start()
    httpd = http.server.ThreadingHTTPServer(("0.0.0.0", 8000), Script)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    print("listening on 4444, 3333 and 8000", flush=True)
    serve(4444, shell_catcher)
