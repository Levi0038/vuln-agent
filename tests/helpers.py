import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


class ReconHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Server", "test-server")
            self.end_headers()
            self.wfile.write(
                b"<html><title>Stage 4 Target</title><body>"
                b"<a href='/login?next=/admin'>login</a>"
                b"<a href='/api/users?id=1'>api</a>"
                b"<script src='/static/app.js'></script>"
                b"<form method='post' action='/upload'>"
                b"<input type='file' name='avatar'>"
                b"<input type='hidden' name='user_id' value='1'>"
                b"</form>"
                b"</body></html>"
            )
            return
        if self.path == "/static/app.js":
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.end_headers()
            self.wfile.write(
                b"fetch('/api/admin/debug?token=test');"
                b"const api_key='test-secret-value-12345';"
            )
            return
        if self.path == "/.env":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"APP_KEY=base64:test\nDB_PASSWORD=secret\n")
            return
        if self.path.lower() in {"/.git/head", "/%2egit/head", "/%2e%67it/head", "/.git%2fhead"}:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ref: refs/heads/main\n")
            return
        if self.path == "/uploads/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><title>Index of /uploads/</title>Index of /uploads/</html>")
            return
        if self.path == "/phpinfo.php":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html>phpinfo()</html>")
            return
        if self.path == "/debug":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"debug stack trace exception")
            return
        if self.path == "/actuator/env":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"propertySources":[]}')
            return
        if self.path.startswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", self.path.split("url=", 1)[-1])
            self.end_headers()
            return
        if self.path == "/openapi.json":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"openapi":"3.0.0","paths":{"/api/users":{}}}')
            return
        if self.path == "/cors":
            self.send_response(200)
            origin = self.headers.get("Origin", "*")
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
            self.wfile.write(b"cors")
            return
        if self.path.startswith("/reflect"):
            parsed = urlparse(self.path)
            params = parse_qs(parsed.query)
            value = params.get("locale", [""])[0]
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(f"<html><body>{value}</body></html>".encode("utf-8"))
            return
        if self.path == "/robots.txt":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"User-agent: *\nDisallow: /admin\nSitemap: /sitemap.xml\n")
            return
        if self.path == "/sitemap.xml":
            self.send_response(200)
            self.send_header("Content-Type", "application/xml")
            self.end_headers()
            self.wfile.write(
                b"<?xml version='1.0'?><urlset>"
                b"<url><loc>http://127.0.0.1:1/from-sitemap</loc></url>"
                b"</urlset>"
            )
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return


def start_server() -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), ReconHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}"
