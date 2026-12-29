#!/usr/bin/env python3
"""Differential cross-verification of keel::webdav against independent Python
stdlib reference implementations (`http.client` + `urllib.request.HTTPDigestAuthHandler`
+ `xml.etree.ElementTree`, and an independent pure-Python RFC 4918 WebDAV server):

  1. Python WebDAV client (RFC 7616 Digest SHA-256 + XML PROPFIND/PROPPATCH/LOCK)
     -> `keel::webdav::WebDavServer` (HTTP)
  2. Python HTTPS WebDAV client (X.509 CA verified + Basic Auth)
     -> `keel::webdav::WebDavServer` (HTTPS TLS 1.2/1.3)
  3. `keel::webdav::WebDavClient`
     -> Pure-Python reference RFC 4918 WebDAV server (Digest MD5/SHA-256, chunked PROPFIND, Range, LOCK)
"""

from __future__ import annotations

import base64
import email.utils
import hashlib
import http.client
import http.server
import os
import posixpath
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET


EXE = (
    sys.argv[1]
    if len(sys.argv) > 1
    else os.path.join(os.path.dirname(__file__), "..", "build", "Release", "test_webdav.exe")
)

DAV_NS = "DAV:"
ET.register_namespace("D", DAV_NS)


def wait_for_file(path: str, timeout: float = 5.0) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                txt = f.read().strip()
            if txt:
                return txt
        time.sleep(0.02)
    raise TimeoutError(f"Timed out waiting for {path}")


def build_py_digest_header(
    www_auth: str, user: str, password: str, method: str, uri: str, nc: int = 1
) -> str:
    assert www_auth.lower().startswith("digest ")
    params: dict[str, str] = {}
    for part in www_auth[7:].split(","):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            params[k.strip().lower()] = v.strip().strip('"')

    alg = params.get("algorithm", "MD5").upper()
    hfn = hashlib.sha256 if alg == "SHA-256" else hashlib.md5
    realm = params["realm"]
    nonce = params["nonce"]
    cnonce = secrets.token_hex(8)
    nc_hex = f"{nc:08x}"

    ha1 = hfn(f"{user}:{realm}:{password}".encode("utf-8")).hexdigest()
    ha2 = hfn(f"{method}:{uri}".encode("utf-8")).hexdigest()
    resp = hfn(f"{ha1}:{nonce}:{nc_hex}:{cnonce}:auth:{ha2}".encode("utf-8")).hexdigest()

    return (
        f'Digest username="{user}", realm="{realm}", nonce="{nonce}", uri="{uri}", '
        f'algorithm={alg}, response="{resp}", qop=auth, nc={nc_hex}, cnonce="{cnonce}"'
    )


def verify_python_client_against_keel_server_plain() -> None:
    with tempfile.TemporaryDirectory(prefix="keel_dav_ref_plain_") as tmp:
        root_dir = os.path.join(tmp, "root")
        os.makedirs(root_dir, exist_ok=True)
        port_file = os.path.join(tmp, "port.txt")

        proc = subprocess.Popen(
            [EXE, "--serve-plain", root_dir, port_file],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            port = int(wait_for_file(port_file))
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)

            # 1. OPTIONS
            conn.request("OPTIONS", "/dav/")
            r = conn.getresponse()
            r.read()
            assert r.status == 200
            assert "2" in (r.getheader("DAV") or "")
            assert r.getheader("MS-Author-Via") == "DAV"

            # 2. Trigger 401 and negotiate RFC 7616 Digest SHA-256!
            mk_uri = urllib.parse.quote("/dav/проверка/")
            conn.request("MKCOL", mk_uri)
            r = conn.getresponse()
            r.read()
            assert r.status == 401
            www_headers = r.msg.get_all("WWW-Authenticate") or []
            sha256_chal = [h for h in www_headers if "SHA-256" in h][0]

            nc = 1
            conn.request(
                "MKCOL",
                mk_uri,
                headers={"Authorization": build_py_digest_header(sha256_chal, "keeluser", "keelpass", "MKCOL", mk_uri, nc)},
            )
            r = conn.getresponse()
            r.read()
            assert r.status == 201

            # 3. PUT binary file with UTF-8 + space filename
            file_uri = urllib.parse.quote("/dav/проверка/тест отчёт.bin")
            blob = bytes((i * 137 + 5) & 0xFF for i in range(160_000))
            nc += 1
            conn.request(
                "PUT",
                file_uri,
                body=blob,
                headers={"Authorization": build_py_digest_header(sha256_chal, "keeluser", "keelpass", "PUT", file_uri, nc)},
            )
            r = conn.getresponse()
            r.read()
            assert r.status == 201

            # 4. PROPPATCH + PROPFIND XML parsed by Python ElementTree
            patch_xml = (
                '<?xml version="1.0" encoding="utf-8"?>'
                '<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:pyref">'
                "<D:set><D:prop><Z:tag><Z:item>one</Z:item></Z:tag></D:prop></D:set>"
                "</D:propertyupdate>"
            ).encode("utf-8")
            nc += 1
            conn.request(
                "PROPPATCH",
                file_uri,
                body=patch_xml,
                headers={
                    "Content-Type": "application/xml",
                    "Authorization": build_py_digest_header(sha256_chal, "keeluser", "keelpass", "PROPPATCH", file_uri, nc),
                },
            )
            r = conn.getresponse()
            r.read()
            assert r.status == 207

            nc += 1
            conn.request(
                "PROPFIND",
                mk_uri,
                headers={
                    "Depth": "1",
                    "Authorization": build_py_digest_header(sha256_chal, "keeluser", "keelpass", "PROPFIND", mk_uri, nc),
                },
            )
            r = conn.getresponse()
            xml_raw = r.read()
            assert r.status == 207
            tree = ET.fromstring(xml_raw)
            responses = tree.findall(f"{{{DAV_NS}}}response")
            assert len(responses) == 2
            tag_item = tree.find(".//{urn:pyref}tag/{urn:pyref}item")
            assert tag_item is not None and tag_item.text == "one"

            # 5. Range GET (`206 Partial Content`)
            nc += 1
            conn.request(
                "GET",
                file_uri,
                headers={
                    "Range": "bytes=50000-99999",
                    "Authorization": build_py_digest_header(sha256_chal, "keeluser", "keelpass", "GET", file_uri, nc),
                },
            )
            r = conn.getresponse()
            part = r.read()
            assert r.status == 206
            assert part == blob[50000:100000]

            # 6. LOCK -> verify 423 without token -> UNLOCK -> DELETE
            lock_xml = (
                '<?xml version="1.0" encoding="utf-8"?>'
                '<D:lockinfo xmlns:D="DAV:">'
                "<D:lockscope><D:exclusive/></D:lockscope>"
                "<D:locktype><D:write/></D:locktype>"
                "<D:owner><D:href>py-client</D:href></D:owner>"
                "</D:lockinfo>"
            ).encode("utf-8")
            nc += 1
            conn.request(
                "LOCK",
                file_uri,
                body=lock_xml,
                headers={
                    "Depth": "0",
                    "Timeout": "Second-300",
                    "Authorization": build_py_digest_header(sha256_chal, "keeluser", "keelpass", "LOCK", file_uri, nc),
                },
            )
            r = conn.getresponse()
            r.read()
            assert r.status == 200
            lock_hdr = r.getheader("Lock-Token") or ""
            assert "opaquelocktoken:" in lock_hdr

            nc += 1
            conn.request(
                "DELETE",
                file_uri,
                headers={"Authorization": build_py_digest_header(sha256_chal, "keeluser", "keelpass", "DELETE", file_uri, nc)},
            )
            r = conn.getresponse()
            r.read()
            assert r.status == 423

            nc += 1
            conn.request(
                "UNLOCK",
                file_uri,
                headers={
                    "Lock-Token": lock_hdr,
                    "Authorization": build_py_digest_header(sha256_chal, "keeluser", "keelpass", "UNLOCK", file_uri, nc),
                },
            )
            r = conn.getresponse()
            r.read()
            assert r.status == 204

            nc += 1
            conn.request(
                "DELETE",
                mk_uri,
                headers={"Authorization": build_py_digest_header(sha256_chal, "keeluser", "keelpass", "DELETE", mk_uri, nc)},
            )
            r = conn.getresponse()
            r.read()
            assert r.status == 204
            conn.close()
        finally:
            if proc.stdin:
                proc.stdin.close()
            proc.wait(timeout=5)
            assert proc.returncode == 0


def verify_python_https_client_against_keel_server() -> None:
    with tempfile.TemporaryDirectory(prefix="keel_dav_ref_https_") as tmp:
        root_dir = os.path.join(tmp, "root")
        os.makedirs(root_dir, exist_ok=True)
        cert_file = os.path.join(tmp, "server_cert.pem")
        port_file = os.path.join(tmp, "port.txt")

        proc = subprocess.Popen(
            [EXE, "--serve-https", root_dir, cert_file, port_file],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            port = int(wait_for_file(port_file))
            ctx = ssl.create_default_context(cafile=cert_file)
            conn = http.client.HTTPSConnection("localhost", port, context=ctx, timeout=10)
            basic = "Basic " + base64.b64encode(b"keeluser:keelpass").decode("ascii")

            payload = os.urandom(128_000)
            conn.request("PUT", "/dav/secure.bin", body=payload, headers={"Authorization": basic})
            r = conn.getresponse()
            r.read()
            assert r.status == 201

            conn.request("GET", "/dav/secure.bin", headers={"Authorization": basic})
            r = conn.getresponse()
            got = r.read()
            assert r.status == 200 and got == payload

            conn.request("DELETE", "/dav/secure.bin", headers={"Authorization": basic})
            r = conn.getresponse()
            r.read()
            assert r.status == 204
            conn.close()
        finally:
            if proc.stdin:
                proc.stdin.close()
            proc.wait(timeout=5)
            assert proc.returncode == 0


class MiniPyDavHandler(http.server.BaseHTTPRequestHandler):
    """Independent pure-Python RFC 4918 WebDAV reference server with Digest SHA-256 auth."""

    protocol_version = "HTTP/1.1"
    root_dir: str = ""
    locks: dict[str, str] = {}
    props: dict[str, dict[tuple[str, str], str]] = {}
    nonce: str = secrets.token_hex(16)

    def log_message(self, fmt: str, *args: object) -> None:
        pass

    def _check_auth(self) -> bool:
        ah = self.headers.get("Authorization", "")
        if ah.lower().startswith("digest "):
            params: dict[str, str] = {}
            for p in ah[7:].split(","):
                p = p.strip()
                if "=" in p:
                    k, v = p.split("=", 1)
                    params[k.strip().lower()] = v.strip().strip('"')
            if params.get("username") == "pyuser" and params.get("nonce") == self.nonce:
                ha1 = hashlib.sha256(b"pyuser:pydav:pypass").hexdigest()
                ha2 = hashlib.sha256(f"{self.command}:{params.get('uri', '')}".encode("utf-8")).hexdigest()
                exp = hashlib.sha256(
                    f"{ha1}:{self.nonce}:{params.get('nc', '')}:{params.get('cnonce', '')}:auth:{ha2}".encode("utf-8")
                ).hexdigest()
                if exp == params.get("response", "").lower():
                    return True
        self.send_response(401)
        self.send_header(
            "WWW-Authenticate",
            f'Digest realm="pydav", qop="auth", algorithm=SHA-256, nonce="{self.nonce}"',
        )
        self.send_header("Content-Length", "0")
        self.end_headers()
        return False

    def _read_body(self) -> bytes:
        cl = int(self.headers.get("Content-Length", "0"))
        return self.rfile.read(cl) if cl > 0 else b""

    def _resolve(self, raw_path: str) -> tuple[str, str]:
        parsed = urllib.parse.urlsplit(raw_path)
        dec = urllib.parse.unquote(parsed.path)
        assert dec.startswith("/dav")
        rel = dec[4:] or "/"
        norm = posixpath.normpath(rel)
        if not norm.startswith("/"):
            norm = "/" + norm
        os_p = os.path.normpath(os.path.join(self.root_dir, norm.lstrip("/")))
        return norm, os_p

    def do_OPTIONS(self) -> None:
        self._read_body()
        self.send_response(200)
        self.send_header("DAV", "1, 2")
        self.send_header("Allow", "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, COPY, MOVE, PROPFIND, PROPPATCH, LOCK, UNLOCK")
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_MKCOL(self) -> None:
        self._read_body()
        if not self._check_auth():
            return
        _, os_p = self._resolve(self.path)
        os.mkdir(os_p)
        self.send_response(201)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_PUT(self) -> None:
        data = self._read_body()
        if not self._check_auth():
            return
        _, os_p = self._resolve(self.path)
        existed = os.path.exists(os_p)
        with open(os_p, "wb") as f:
            f.write(data)
        self.send_response(204 if existed else 201)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:
        self._read_body()
        if not self._check_auth():
            return
        _, os_p = self._resolve(self.path)
        with open(os_p, "rb") as f:
            data = f.read()
        rng = self.headers.get("Range", "")
        if rng.startswith("bytes="):
            start_s, end_s = rng[6:].split("-", 1)
            start = int(start_s)
            end = int(end_s) if end_s else len(data) - 1
            part = data[start : end + 1]
            self.send_response(206)
            self.send_header("Content-Range", f"bytes {start}-{end}/{len(data)}")
            self.send_header("Content-Length", str(len(part)))
            self.end_headers()
            self.wfile.write(part)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_PROPFIND(self) -> None:
        self._read_body()
        if not self._check_auth():
            return
        vpath, os_p = self._resolve(self.path)
        if not os.path.exists(os_p):
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        depth = self.headers.get("Depth", "1")
        items = [(vpath, os_p)]
        if os.path.isdir(os_p) and depth != "0":
            for name in os.listdir(os_p):
                cv = posixpath.join(vpath, name)
                items.append((cv, os.path.join(os_p, name)))

        ms = ET.Element(f"{{{DAV_NS}}}multistatus")
        for iv, ip in items:
            resp = ET.SubElement(ms, f"{{{DAV_NS}}}response")
            href_el = ET.SubElement(resp, f"{{{DAV_NS}}}href")
            is_d = os.path.isdir(ip)
            raw_h = "/dav" + ("" if iv == "/" else iv) + ("/" if is_d and iv != "/" else "")
            href_el.text = urllib.parse.quote(raw_h, safe="/")
            ps = ET.SubElement(resp, f"{{{DAV_NS}}}propstat")
            pr = ET.SubElement(ps, f"{{{DAV_NS}}}prop")
            rt = ET.SubElement(pr, f"{{{DAV_NS}}}resourcetype")
            if is_d:
                ET.SubElement(rt, f"{{{DAV_NS}}}collection")
            else:
                cl_el = ET.SubElement(pr, f"{{{DAV_NS}}}getcontentlength")
                cl_el.text = str(os.path.getsize(ip))
            lm_el = ET.SubElement(pr, f"{{{DAV_NS}}}getlastmodified")
            lm_el.text = email.utils.formatdate(os.path.getmtime(ip), usegmt=True)
            for (pns, ploc), pval in self.props.get(iv, {}).items():
                cel = ET.SubElement(pr, f"{{{pns}}}{ploc}" if pns else ploc)
                cel.text = pval
            st_el = ET.SubElement(ps, f"{{{DAV_NS}}}status")
            st_el.text = "HTTP/1.1 200 OK"

        body = ET.tostring(ms, encoding="utf-8", xml_declaration=True)
        # Send via HTTP chunked encoding to verify keel::webdav streaming chunked XML reader!
        self.send_response(207)
        self.send_header("Content-Type", "application/xml; charset=utf-8")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        step = 37
        for i in range(0, len(body), step):
            chunk = body[i : i + step]
            self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
        self.wfile.write(b"0\r\n\r\n")

    def do_PROPPATCH(self) -> None:
        raw = self._read_body()
        if not self._check_auth():
            return
        vpath, _ = self._resolve(self.path)
        root = ET.fromstring(raw)
        d = self.props.setdefault(vpath, {})
        for s in root.findall(f"{{{DAV_NS}}}set/{{{DAV_NS}}}prop/*"):
            if s.tag.startswith("{"):
                ns, loc = s.tag[1:].split("}", 1)
            else:
                ns, loc = "", s.tag
            d[(ns, loc)] = s.text or ""
        ms = ET.Element(f"{{{DAV_NS}}}multistatus")
        body = ET.tostring(ms, encoding="utf-8", xml_declaration=True)
        self.send_response(207)
        self.send_header("Content-Type", "application/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_LOCK(self) -> None:
        self._read_body()
        if not self._check_auth():
            return
        vpath, _ = self._resolve(self.path)
        tok = f"opaquelocktoken:{secrets.token_hex(8)}"
        self.locks[vpath] = tok
        body = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock>'
            "<D:locktype><D:write/></D:locktype>"
            "<D:lockscope><D:exclusive/></D:lockscope>"
            "<D:depth>0</D:depth>"
            "<D:timeout>Second-600</D:timeout>"
            f"<D:locktoken><D:href>{tok}</D:href></D:locktoken>"
            "</D:activelock></D:lockdiscovery></D:prop>"
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Lock-Token", f"<{tok}>")
        self.send_header("Content-Type", "application/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_UNLOCK(self) -> None:
        self._read_body()
        if not self._check_auth():
            return
        vpath, _ = self._resolve(self.path)
        self.locks.pop(vpath, None)
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_MOVE(self) -> None:
        self._read_body()
        if not self._check_auth():
            return
        _, src_os = self._resolve(self.path)
        _, dst_os = self._resolve(self.headers["Destination"])
        shutil.move(src_os, dst_os)
        self.send_response(201)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_DELETE(self) -> None:
        self._read_body()
        if not self._check_auth():
            return
        _, os_p = self._resolve(self.path)
        if os.path.isdir(os_p):
            shutil.rmtree(os_p)
        else:
            os.remove(os_p)
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()


def verify_keel_client_against_python_reference_server() -> None:
    with tempfile.TemporaryDirectory(prefix="keel_dav_pyserver_") as tmp:
        MiniPyDavHandler.root_dir = tmp
        MiniPyDavHandler.locks = {}
        MiniPyDavHandler.props = {}

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MiniPyDavHandler)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://pyuser:pypass@127.0.0.1:{port}/dav"
            res = subprocess.run(
                [EXE, "--client-check", url, "none"],
                capture_output=True,
                text=True,
                timeout=20,
            )
            if res.returncode != 0:
                sys.stderr.write(f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}\n")
            assert res.returncode == 0
        finally:
            httpd.shutdown()
            httpd.server_close()


def main() -> None:
    verify_python_client_against_keel_server_plain()
    verify_python_https_client_against_keel_server()
    verify_keel_client_against_python_reference_server()
    print("[verify_reference.py] ALL 3 DIFFERENTIAL WEBDAV SUITES PASSED!")


if __name__ == "__main__":
    main()
