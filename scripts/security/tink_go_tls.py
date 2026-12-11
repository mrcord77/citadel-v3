"""Loopback-only TLS transport fixture for the Go Tink client rehearsal."""
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
from threading import Thread


@contextmanager
def tls_origin(backend):
    class Forward(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            size = int(self.headers["Content-Length"])
            if size > 65536 or not self.path.startswith("/api/v1/"):
                self.send_error(400)
                return
            upstream = HTTPConnection("127.0.0.1",backend,timeout=10)
            try:
                upstream.request("POST",self.path,body=self.rfile.read(size),headers={
                    "Content-Type":"application/json","Authorization":self.headers["Authorization"]})
                response = upstream.getresponse()
                raw = response.read()
                self.send_response(response.status)
                self.send_header("Content-Length",str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            finally:
                upstream.close()
    with tempfile.TemporaryDirectory() as tmp:
        cert, secret = Path(tmp)/"test.crt",Path(tmp)/"test.key"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                        "-subj","/CN=localhost","-addext","subjectAltName=IP:127.0.0.1",
                        "-out",str(cert),"-keyout",str(secret)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
        https = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        https.load_cert_chain(cert,secret)
        with ThreadingHTTPServer(("127.0.0.1",0),Forward) as tls:
            tls.socket = https.wrap_socket(tls.socket,server_side=True)
            thread = Thread(target=tls.serve_forever)
            thread.start()
            try:
                yield f"https://127.0.0.1:{tls.server_port}", cert
            finally:
                tls.shutdown()
                thread.join()


@contextmanager
def client(binary, backend, key):
    with tls_origin(backend) as (origin, cert):
        def invoke(mode, token, value, aad, *, expected=True, trusted=True):
            env=dict(os.environ,CITADEL_API_KEY=token,CITADEL_API_URL=origin)
            if trusted:
                env["SSL_CERT_FILE"]=str(cert)
            else:
                env.pop("SSL_CERT_FILE",None)
            result = subprocess.run([binary,mode,key,"billing/2026/receipt",aad.decode()],env=env,
                                     input=value,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=25)
            assert (result.returncode==0)==expected, (mode,result.returncode,result.stderr[:250])
            if not expected:
                assert not result.stdout
            return result.stdout
        yield invoke
