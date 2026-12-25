#!/usr/bin/env python3
"""Uji end-to-end: jalankan upstream palsu + Alnilam, lalu kirim kasus uji."""
import http.server, os, socket, subprocess, sys, threading, time

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers()
        self.wfile.write(b"ok")
    do_POST = do_GET
    def log_message(self, *a): pass

up = http.server.ThreadingHTTPServer(("127.0.0.1", 18081), H)
threading.Thread(target=up.serve_forever, daemon=True).start()
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
waf = subprocess.Popen([os.path.join(root, "build", "alnilam"), "--listen", "127.0.0.1:18080",
                        "--upstream", "127.0.0.1:18081"], stdout=subprocess.DEVNULL)
time.sleep(0.5)

def req(target, body=b"", ctype=None, extra="", method=None):
    m = method or ("POST" if body else "GET")
    head = f"{m} {target} HTTP/1.1\r\nHost: app\r\n{extra}"
    if ctype: head += f"Content-Type: {ctype}\r\n"
    if body: head += f"Content-Length: {len(body)}\r\n"
    s = socket.create_connection(("127.0.0.1", 18080), timeout=5)
    s.sendall(head.encode() + b"\r\n" + body)
    data = s.recv(4096); s.close()
    return int(data.split()[1])

FORM, JSON = "application/x-www-form-urlencoded", "application/json"
bad = ["http://127.0.0.1/", "http://localhost:9/", "http://169.254.169.254/latest/", "http://2130706433/",
       "http://0x7f000001/", "http://0177.0.0.1/", "http://127.1/", "http://[::1]/", "http://[::ffff:127.0.0.1]/",
       "http://10.0.0.5/", "http://a@127.0.0.1/", "file:///etc/passwd", "gopher://127.0.0.1:6379/", "//127.0.0.1/",
       "127.0.0.1", "http%253A%252F%252F127.0.0.1"]
cases = [(f"query {u}", 403, dict(target="/f?url=" + u)) for u in bad]
cases += [
    ("IP publik", 200, dict(target="/f?url=http://93.184.215.14/")),
    ("path relatif", 200, dict(target="/login?next=/home")),
    ("teks biasa", 200, dict(target="/s?q=halo&security=on")),
    ("form", 403, dict(target="/f", body=b"webhook_url=http%3A%2F%2F127.0.0.1", ctype=FORM)),
    ("json escape", 403, dict(target="/f", body=rb'{"a":{"callback":"http:\/\/\u0031\u00327.0.0.1"}}', ctype=JSON)),
    ("json aman", 200, dict(target="/f", body=b'{"name":"alnilam"}', ctype=JSON)),
    ("multipart", 403, dict(target="/f", body=b"x", ctype="multipart/form-data; boundary=a")),
    ("header X-", 403, dict(target="/", extra="X-Callback-Url: http://127.0.0.1/\r\n")),
    ("chunked", 501, dict(target="/", extra="Transfer-Encoding: chunked\r\n")),
    ("double CL", 400, dict(target="/", extra="Content-Length: 0\r\nContent-Length: 0\r\n")),
    ("absolute-form", 400, dict(target="http://127.0.0.1/")),
]
fail = 0
try:
    for name, want, kw in cases:
        got = req(**kw)
        if got != want: fail += 1
        print(f"{'PASS' if got == want else 'FAIL'}  {got}  {name}")
finally:
    waf.kill(); up.shutdown()
print(f"\n{len(cases) - fail}/{len(cases)} lolos")
sys.exit(1 if fail else 0)
