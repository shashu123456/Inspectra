#!/usr/bin/env python3
"""Target 14: hardened app with preload-ready HSTS, strict CSP, secure cookie,
explicit CORS origin and a valid security.txt."""

import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT = 8014
SECURITY_TXT = (
    b"Contact: mailto:security@example.com\n"
    b"Expires: 2099-12-31T00:00:00Z\n"
    b"Preferred-Languages: en\n"
)


class Handler(BaseHTTPRequestHandler):
    server_version = ""

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/.well-known/security.txt":
            body = SECURITY_TXT
            content_type = "text/plain; charset=utf-8"
        else:
            body = b"<html><body><h1>Target 14: hardened headers</h1></body></html>"
            content_type = "text/html"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header(
            "Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload"
        )
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
        )
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "camera=()")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Access-Control-Allow-Origin", "https://app.example.com")
        # Lab-only placeholder value: the scanner must never print it.
        self.send_header(
            "Set-Cookie",
            "__Host-session=lab-only-not-a-secret; Secure; HttpOnly; SameSite=Strict; Path=/",
        )
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        msg = f"{self.address_string()} - - [{self.log_date_time_string()}] {format % args}\n"
        sys.stderr.write(msg)


if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", PORT), Handler)
    print(f"Target 14 running on port {PORT}")
    server.serve_forever()
