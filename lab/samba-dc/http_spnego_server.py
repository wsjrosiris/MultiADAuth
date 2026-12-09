#!/usr/bin/env python3
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
import gssapi

KEYTAB_PATH = os.environ.get("KRB5_KTNAME", "/etc/krb5.http.keytab")
os.environ["KRB5_KTNAME"] = KEYTAB_PATH


class SpnegoHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Negotiate "):
            self.send_response(401)
            self.send_header("WWW-Authenticate", "Negotiate")
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"401 Unauthorized - Negotiate required\n")
            return

        token_b64 = auth.split(" ", 1)[1].strip()
        try:
            in_token = base64.b64decode(token_b64)
            server_creds = gssapi.Credentials(usage="accept")
            ctx = gssapi.SecurityContext(creds=server_creds, usage="accept")
            out_token = ctx.step(in_token)

            initiator = str(ctx.initiator_name) if ctx.complete else "in-progress"
            self.send_response(200)
            if out_token:
                self.send_header("WWW-Authenticate", "Negotiate " + base64.b64encode(out_token).decode("ascii"))
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            body = f"SSO OK! Authenticated Kerberos Principal: {initiator}\n"
            self.wfile.write(body.encode("utf-8"))
        except Exception as ex:
            self.send_response(403)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(f"Kerberos/SPNEGO error: {ex}\n".encode("utf-8"))

    def log_message(self, format, *args):
        print(f"[HTTP-SPNEGO] {format % args}", flush=True)


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 80), SpnegoHandler).serve_forever()
