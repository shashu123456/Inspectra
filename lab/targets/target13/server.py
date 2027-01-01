#!/usr/bin/env python3
"""Target 13: modern app with weak cookie, short HSTS, weak CSP, wildcard CORS
and no security.txt."""

import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT = 8013


class Handler(BaseHTTPRequestHandler):
    server_version = ""

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
        )
        self.send_header("Strict-Transport-Security", "max-age=3600")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "camera=()")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Access-Control-Allow-Origin", "*")
        # Lab-only placeholder value: the scanner must never print it.
        self.send_header("Set-Cookie", "session=lab-only-not-a-secret; Path=/")
        self.end_headers()
        self.wfile.write(b"<html><body><h1>Target 13: weak web hardening</h1></body></html>")

    def log_message(self, format, *args):
        msg = f"{self.address_string()} - - [{self.log_date_time_string()}] {format % args}\n"
        sys.stderr.write(msg)


if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", PORT), Handler)
    print(f"Target 13 running on port {PORT}")
    server.serve_forever()
