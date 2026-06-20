import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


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
            self.wfile.write(b"fetch('/api/admin/debug?token=test')")
            return
        if self.path == "/openapi.json":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"openapi":"3.0.0","paths":{"/api/users":{}}}')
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
