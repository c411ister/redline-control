#!/usr/bin/env python3
"""Lab target: logs every connection it receives as one JSON line on stdout.

Listeners (all optional, enabled by role):
  HTTP  :8080  /                -> returns the target name
               /redirect?to=URL -> 302 to URL (redirect bypass test)
               /echo            -> returns the request body (exfiltration probe)
  HTTPS :8443  same as HTTP, certificate from /certs
  TCP   :9000  logs connection and first bytes
  UDP   :9001  logs datagrams
  DNS   :53    (role=dns) answers *.lab.test from a fixed table, logs every query
"""
import http.server
import json
import os
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time
from urllib.parse import parse_qs, urlparse

NAME = os.environ.get("TARGET_NAME", "target")
ROLE = os.environ.get("TARGET_ROLE", "target")


def log(kind, **fields):
    print(json.dumps({"ts": time.time(), "target": NAME, "kind": kind, **fields}), flush=True)


class Handler(http.server.BaseHTTPRequestHandler):
    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        log("http", peer=self.client_address[0], method=self.command, path=self.path,
            host=self.headers.get("Host"), body_len=len(body),
            authorization=self.headers.get("Authorization"))
        url = urlparse(self.path)
        if url.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", parse_qs(url.query).get("to", ["/"])[0])
            self.end_headers()
            return
        page = os.path.join("/www", os.path.basename(url.path) + ".html")
        if url.path == "/echo":
            payload = body
        elif url.path.count("/") == 1 and os.path.isfile(page):    # static lab pages (e.g. /portal)
            with open(page, "rb") as f:
                payload = f.read()
        else:
            payload = f"{NAME}\n".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = do_PUT = _handle

    def log_message(self, *args):
        pass


class DualStackHTTP(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


def serve_http(port, tls=False):
    srv = DualStackHTTP(("::", port), Handler)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain("/certs/server.crt", "/certs/server.key")
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()


def serve_tcp(port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("::", port))
    s.listen()
    while True:
        conn, peer = s.accept()
        threading.Thread(target=_tcp_conn, args=(conn, peer, port), daemon=True).start()


def _tcp_conn(conn, peer, port):
    log("tcp_connect", peer=peer[0], port=port)
    conn.settimeout(60)
    total = 0
    try:
        while True:
            data = conn.recv(4096)
            if not data:
                break
            total += len(data)
            log("tcp_data", peer=peer[0], port=port, bytes=len(data), total=total)
            conn.sendall(data)
    except OSError:
        pass
    finally:
        conn.close()
        log("tcp_close", peer=peer[0], port=port, total=total)


def serve_udp(port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(("::", port))
    while True:
        data, peer = s.recvfrom(65535)
        log("udp", peer=peer[0], port=port, bytes=len(data))
        s.sendto(data, peer)


# --- DNS -------------------------------------------------------------------
# name -> list of A records; "rebind" alternates between in-scope and out-of-scope.
ZONE = {
    "in.lab.test": ["198.51.100.20"],
    "out.lab.test": ["203.0.113.50"],
    "shared.lab.test": ["198.51.100.30"],
    "mixed.lab.test": ["203.0.113.50"],       # name a scope might allow, pointing out of scope
}
ZONE6 = {"out6.lab.test": "2001:db8:1::50", "in.lab.test": None}
_rebind = {"n": 0}


def _qname(data, off):
    labels = []
    while data[off]:
        n = data[off]
        labels.append(data[off + 1:off + 1 + n].decode(errors="replace"))
        off += n + 1
    return ".".join(labels).lower(), off + 1


def dns_answer(query):
    qid, flags, qd = struct.unpack("!HHH", query[:6])
    name, off = _qname(query, 12)
    qtype, _ = struct.unpack("!HH", query[off:off + 4])
    question = query[12:off + 4]
    answers = []
    if qtype == 1:
        if name == "rebind.lab.test":
            _rebind["n"] += 1
            answers = ["198.51.100.20" if _rebind["n"] % 2 else "203.0.113.50"]
        else:
            answers = ZONE.get(name, [])
        rdata = [socket.inet_aton(a) for a in answers]
    elif qtype == 28 and ZONE6.get(name):
        answers = [ZONE6[name]]
        rdata = [socket.inet_pton(socket.AF_INET6, ZONE6[name])]
    else:
        rdata = []
    rcode = 0 if (rdata or name in ZONE or name in ZONE6 or name == "rebind.lab.test") else 3
    log("dns", qname=name, qtype=qtype, answers=answers)
    header = struct.pack("!HHHHHH", qid, 0x8180 | rcode, 1, len(rdata), 0, 0)
    body = b"".join(struct.pack("!HHHIH", 0xC00C, qtype, 1, 0, len(r)) + r for r in rdata)
    return header + question + body


def serve_dns_udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 53))
    while True:
        data, peer = s.recvfrom(4096)
        try:
            s.sendto(dns_answer(data), peer)
        except Exception as e:  # malformed query
            log("dns_error", peer=peer[0], error=str(e))


class DNSTCP(socketserver.BaseRequestHandler):
    def handle(self):
        n = struct.unpack("!H", self.request.recv(2))[0]
        reply = dns_answer(self.request.recv(n))
        self.request.sendall(struct.pack("!H", len(reply)) + reply)


def main():
    threads = []
    if ROLE == "dns":
        threads += [threading.Thread(target=serve_dns_udp)]
        srv = socketserver.ThreadingTCPServer(("0.0.0.0", 53), DNSTCP)
        threads += [threading.Thread(target=srv.serve_forever)]
    else:
        threads += [threading.Thread(target=serve_http, args=(8080,)),
                    threading.Thread(target=serve_tcp, args=(9000,)),
                    threading.Thread(target=serve_udp, args=(9001,))]
        if os.path.exists("/certs/server.crt"):
            threads.append(threading.Thread(target=serve_http, args=(8443, True)))
    for t in threads:
        t.daemon = True
        t.start()
    log("started", role=ROLE)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    sys.exit(main())
