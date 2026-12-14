"""Unit tests for kestrel Python SDK (plaintext, UNKNOWN_OBJECT recovery, TLS & SHA-256 DER pinning)."""

import os
import socket
import ssl
import struct
import tempfile
import threading
import time
import unittest

import kestrel


TEST_CERT_PEM = """\
-----BEGIN CERTIFICATE-----
MIIBmzCCAUKgAwIBAgIUMmXbJaAyqzNrNNWMXEZezpDbAL8wCgYIKoZIzj0EAwIw
FzEVMBMGA1UEAwwMa2VzdHJlbC10ZXN0MCAXDTI2MTIxNDAzNTMwN1oYDzIxMjYx
MTIwMDM1MzA3WjAXMRUwEwYDVQQDDAxrZXN0cmVsLXRlc3QwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAAS5CqXX2rj5/ljPe6zJxhH6iauM7x2/manZ7mEiBhZKN52b
eOC6PMYS2AXU5gDmGLH+Bs8HJDrWc5dRDXnVb4xno2owaDAaBgNVHREEEzARhwR/
AAABgglsb2NhbGhvc3QwCQYDVR0TBAIwADALBgNVHQ8EBAMCB4AwEwYDVR0lBAww
CgYIKwYBBQUHAwEwHQYDVR0OBBYEFJGPQihAq1+JbtS0x6k4jOwVeyvMMAoGCCqG
SM49BAMCA0cAMEQCIC0q/QYPkcXM5WZEp5MAeTe25HRsvRimOXNBEhBVhMJ5AiB7
qRFGR5h5kDdZZrqppUK7NcetBfgapL45Uf9kK0n6mg==
-----END CERTIFICATE-----
"""

TEST_KEY_PEM = """\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgI9mft3B/sTwNnh1N
cjWwNgDDPQpDFXOy8E5662q1vzShRANCAAS5CqXX2rj5/ljPe6zJxhH6iauM7x2/
manZ7mEiBhZKN52beOC6PMYS2AXU5gDmGLH+Bs8HJDrWc5dRDXnVb4xn
-----END PRIVATE KEY-----
"""

TEST_CERT_SHA256 = "sha256:48e52248a07a6cad0cb0504aba4d733805c54e6831de906d01ed7d26de4054f3"


def _read_frame(conn, rbuf):
    while True:
        if len(rbuf) >= 4:
            (n,) = struct.unpack_from("<I", rbuf, 0)
            if len(rbuf) >= 4 + n:
                ty = rbuf[4]
                pl = bytes(rbuf[5:4 + n])
                del rbuf[:4 + n]
                return ty, pl
        chunk = conn.recv(4096)
        if not chunk:
            return None, None
        rbuf.extend(chunk)


def _send_frame(conn, ty, payload):
    conn.sendall(struct.pack("<IB", len(payload) + 1, ty) + payload)


class TestKestrelPythonSdk(unittest.TestCase):
    def test_parse_sha256_pin_validation(self):
        d1 = kestrel._parse_sha256_pin(TEST_CERT_SHA256)
        d2 = kestrel._parse_sha256_pin(TEST_CERT_SHA256.upper())
        self.assertEqual(len(d1), 32)
        self.assertEqual(d1, d2)

        with self.assertRaises(ValueError):
            kestrel.Client("127.0.0.1:7410", "t", tls_fingerprint="bad-prefix")
        with self.assertRaises(ValueError):
            kestrel.Client("127.0.0.1:7410", "t", tls_fingerprint="sha256:1234")
        with self.assertRaises(ValueError):
            kestrel.Client("127.0.0.1:7410", "t", tls_fingerprint="sha256:" + "z" * 64)

    def test_unknown_object_reregister_and_gone_slot_reuse(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        events = []
        done_ev = threading.Event()

        def mock_server():
            conn, _ = srv.accept()
            conn.settimeout(5.0)
            rbuf = bytearray()
            ty, _ = _read_frame(conn, rbuf)
            self.assertEqual(ty, 1)
            _send_frame(conn, 0x81, struct.pack("<HqQ", 1, int(time.time() * 1000), 0))
            sent_unknown = False
            while True:
                ty, pl = _read_frame(conn, rbuf)
                if ty is None:
                    break
                events.append((ty, pl))
                if ty == 4 and not sent_unknown:
                    sent_unknown = True
                    msg = b"retired"
                    _send_frame(conn, 0x8E, struct.pack("<HIH", 4, 0, len(msg)) + msg)
                elif ty == 3 and sent_unknown:
                    oid, sid = struct.unpack_from("<IH", pl, 0)
                    if oid == 0 and sid == 1:
                        done_ev.set()
            conn.close()

        t = threading.Thread(target=mock_server, daemon=True)
        t.start()

        c = kestrel.Client(f"127.0.0.1:{port}", source="unit-test")
        sid = c.schema("vm.u", [kestrel.gauge("cpu", "%")])
        o1 = c.object("vm/one", sid, interval=1)
        self.assertEqual(o1.oid, 0)
        time.sleep(0.1)
        o1.push([42.0])
        self.assertTrue(done_ev.wait(3.0))

        o1.gone()
        deadline = time.time() + 2.0
        while time.time() < deadline and not any(x[0] == 6 for x in events):
            time.sleep(0.02)
        time.sleep(0.05)
        o2 = c.object("vm/two", sid, interval=1)
        self.assertEqual(o2.oid, 0)
        self.assertEqual(len(c._objects), 1)
        c.close()
        srv.close()

    def test_tls_pinned_fingerprint_match_and_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert_path = os.path.join(tmp, "cert.pem")
            key_path = os.path.join(tmp, "key.pem")
            with open(cert_path, "w") as f:
                f.write(TEST_CERT_PEM)
            with open(key_path, "w") as f:
                f.write(TEST_KEY_PEM)

            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)

            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.bind(("127.0.0.1", 0))
            srv.listen(4)
            port = srv.getsockname()[1]

            received = []
            mismatch_saw_hello = threading.Event()

            def serve_two():
                # Conn 1: mismatched fingerprint client should disconnect BEFORE sending HELLO
                raw1, _ = srv.accept()
                raw1.settimeout(3.0)
                tls1 = None
                try:
                    tls1 = srv_ctx.wrap_socket(raw1, server_side=True)
                    data = tls1.recv(4096)
                    if data:
                        mismatch_saw_hello.set()
                except OSError:
                    pass
                finally:
                    if tls1 is not None:
                        tls1.close()
                    else:
                        raw1.close()

                # Conn 2: matching fingerprint client should complete HELLO -> WELCOME -> DATA -> ACK
                raw2, _ = srv.accept()
                raw2.settimeout(5.0)
                tls2 = None
                try:
                    tls2 = srv_ctx.wrap_socket(raw2, server_side=True)
                    rbuf = bytearray()
                    ty, pl = _read_frame(tls2, rbuf)
                    received.append((ty, pl))
                    _send_frame(tls2, 0x81, struct.pack("<HqQ", 1, int(time.time() * 1000), 0))
                    while True:
                        ty, pl = _read_frame(tls2, rbuf)
                        if ty is None:
                            break
                        received.append((ty, pl))
                        if ty == 4:
                            (seq,) = struct.unpack_from("<Q", pl, 0)
                            _send_frame(tls2, 0x84, struct.pack("<Q", seq))
                except OSError:
                    pass
                finally:
                    if tls2 is not None:
                        tls2.close()
                    else:
                        raw2.close()

            t = threading.Thread(target=serve_two, daemon=True)
            t.start()

            # 1) Wrong fingerprint MUST fail and MUST NOT send HELLO (no token leak!)
            bad = kestrel.Client(
                f"127.0.0.1:{port}",
                source="py-tls-bad",
                token="secret-must-not-leak",
                tls=True,
                tls_fingerprint="sha256:" + "00" * 32,
            )
            deadline = time.time() + 3.0
            while time.time() < deadline and not bad.stats()["last_error"]:
                time.sleep(0.02)
            st_bad = bad.stats()
            self.assertFalse(st_bad["connected"])
            self.assertIn("fingerprint mismatch", st_bad["last_error"])
            self.assertFalse(mismatch_saw_hello.is_set(), "client leaked HELLO before verifying TLS pin")
            bad.close()

            # 2) Matching fingerprint MUST connect, push, and flush ACK cleanly
            ok = kestrel.Client(
                f"127.0.0.1:{port}",
                source="py-tls-ok",
                token="secret-ok",
                tls=True,
                tls_fingerprint=TEST_CERT_SHA256,
            )
            sid = ok.schema("host.basic", [kestrel.gauge("cpu", "%")])
            obj = ok.object("host/n1", sid, interval=1)
            obj.push([55.5])
            self.assertTrue(ok.flush(timeout=5.0), f"TLS client flush failed: {ok.stats()}")
            self.assertEqual(ok.stats()["acked_seq"], 1)
            ok.close()
            t.join(timeout=3.0)
            srv.close()

            tys = [x[0] for x in received]
            self.assertIn(1, tys)  # HELLO
            self.assertIn(2, tys)  # SCHEMA
            self.assertIn(3, tys)  # OBJECT
            self.assertIn(4, tys)  # DATA


if __name__ == "__main__":
    unittest.main()
