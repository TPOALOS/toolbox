"""Throwaway local servers for scanner tests. Everything binds to 127.0.0.1 on an ephemeral port."""
import http.server
import shutil
import socket
import socketserver
import ssl
import subprocess
import threading


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class TcpServer:
    """Calls handler(conn) for every connection."""

    def __init__(self, handler):
        class H(socketserver.BaseRequestHandler):
            def handle(self_inner):
                try:
                    handler(self_inner.request)
                except OSError:
                    pass
        self.srv = _Server(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def banner_server(banner):
    return TcpServer(lambda conn: conn.sendall(banner))


def silent_server(hold=1.0):
    def handle(conn):
        conn.settimeout(hold)
        try:
            conn.recv(1024)
        except OSError:
            pass
    return TcpServer(handle)


class HttpServer:
    def __init__(self, server_header="nginx/1.22.1", powered_by=None):
        class H(http.server.BaseHTTPRequestHandler):
            def version_string(self_inner):
                return server_header

            def do_HEAD(self_inner):
                self_inner.send_response(200)
                if powered_by:
                    self_inner.send_header("X-Powered-By", powered_by)
                self_inner.send_header("Content-Length", "0")
                self_inner.end_headers()

            do_GET = do_HEAD

            def log_message(self_inner, *a):
                pass
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def have_openssl():
    return shutil.which("openssl") is not None


def make_cert(directory, cn="portlens.test", days=30, san="DNS:portlens.test"):
    """Create a throwaway self-signed certificate with the openssl CLI (nothing is kept in the repository)."""
    cert, key = directory + "/cert.pem", directory + "/key.pem"
    cmd = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", str(days),
           "-subj", "/CN=%s/O=PortlensTest" % cn, "-addext", "subjectAltName=" + san]
    subprocess.run(cmd, check=True, capture_output=True)
    return cert, key


class TlsServer:
    def __init__(self, certfile, keyfile, minimum=None, maximum=None):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile, keyfile)
        if minimum is not None:
            ctx.minimum_version = minimum
        if maximum is not None:
            ctx.maximum_version = maximum
        self.ctx = ctx
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.running = True
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while self.running:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        try:
            conn.settimeout(3)
            with self.ctx.wrap_socket(conn, server_side=True) as tls:
                data = tls.recv(1024)
                if data.startswith(b"HEAD"):
                    tls.sendall(b"HTTP/1.0 200 OK\r\nServer: tls-test/2.0\r\nContent-Length: 0\r\n\r\n")
        except (OSError, ssl.SSLError):
            pass

    def close(self):
        self.running = False
        self.sock.close()
