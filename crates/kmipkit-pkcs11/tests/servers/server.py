# A TLS server whose key is in the KMS: docs/python/platform-keys.md. Its
# arguments are the port, the certificate and the PEM file with the address of the key.
import ssl
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

port, certificate, key = sys.argv[1:]


class Hello(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"from python")


context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(certificate, key)
server = HTTPServer(("127.0.0.1", int(port)), Hello)
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
