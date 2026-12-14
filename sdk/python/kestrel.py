"""kestrel Python SDK（设计 §10）。单文件，只用标准库。

一个后台线程维持到 kestreld 的连接：断了就退避重连、重新声明指标集和对象、
把没确认的帧原样重发（设计 §3.4）。push 只往内存里放一行，不阻塞、不做 IO。

    import kestrel

    c = kestrel.Client("10.0.0.9:7410", source="hyper-agent")
    vm_schema = c.schema("vm.basic", [
        kestrel.gauge("cpu_pct", "%", floor=10),
        kestrel.gauge("mem_used", "B"),
        kestrel.counter("disk_wr_bytes", "B"),
        kestrel.state("power"),
    ])
    vm = c.object("vm/" + uuid, vm_schema, interval=10, attrs={"host": hostname})
    vm.push([cpu, mem, wr_bytes, 1])          # 每 10 秒一次；None 表示这次没有这个字段
    vm.event(kestrel.WARN, "migrate", "to node2")
    vm.gone()                                 # VM 删除时
"""

import collections
import hashlib
import hmac
import os
import socket
import ssl
import struct
import sys
import threading
import time

MAGIC = 0x4C54534B
PROTO_VERSION = 1
OID_NONE = 0xFFFFFFFF
DEFAULT_PORT = 7410

GAUGE, COUNTER, STATE = 0, 1, 2
INFO, WARN, ERROR, CRITICAL = 0, 1, 2, 3
FLAG_NO_BURST = 1

_T_HELLO, _T_SCHEMA, _T_OBJECT, _T_DATA, _T_EVENT, _T_GONE, _T_PING = 1, 2, 3, 4, 5, 6, 7
_T_WELCOME, _T_ACK, _T_PONG, _T_ERROR = 0x81, 0x84, 0x87, 0x8E
_ERR_UNKNOWN_OBJECT = 4

_ROWS_PER_FRAME = 1000
_MAX_FRAME = 1 << 20
_PING_EVERY = 15.0
_MAX_BACKOFF = 30.0
_CLOCK_SKEW_WARN_MS = 60000


class Field(object):
    """指标集里的一个字段。用 gauge() / counter() / state() 构造。"""

    __slots__ = ("name", "kind", "unit", "floor", "flags")

    def __init__(self, name, kind, unit="", floor=0.0, burst=True):
        self.name = name
        self.kind = kind
        self.unit = unit
        self.floor = float(floor)
        self.flags = 0 if burst else FLAG_NO_BURST


def gauge(name, unit="", floor=0.0, burst=True):
    """瞬时值。floor 是突发下限：变化的绝对值小于它不算突发（设计 §6.2）。"""
    return Field(name, GAUGE, unit, floor, burst)


def counter(name, unit="", floor=0.0, burst=True):
    """累计量（单调递增的整数）。服务端换算成每秒速率；floor 针对的是速率。"""
    return Field(name, COUNTER, unit, floor, burst)


def state(name):
    """状态（小整数，0–63 的取值会进状态位图）。每次变化服务端记一条事件。"""
    return Field(name, STATE, "", 0.0, False)


def _str(s):
    b = s.encode("utf-8")
    if len(b) > 0xFFFF:
        b = b[:0xFFFF].decode("utf-8", "ignore").encode("utf-8")
    return struct.pack("<H", len(b)) + b


def _frame(ty, payload):
    return struct.pack("<IB", len(payload) + 1, ty) + payload


def _parse_sha256_pin(pin):
    if not isinstance(pin, str):
        raise ValueError("tls_fingerprint must be a string 'sha256:<64-hex>'")
    s = pin.strip()
    if not s.lower().startswith("sha256:"):
        raise ValueError("tls_fingerprint must start with 'sha256:'")
    hex_part = s[7:].replace(":", "").lower()
    if len(hex_part) != 64:
        raise ValueError("tls_fingerprint must be sha256:<64-hex>")
    try:
        return bytes.fromhex(hex_part)
    except ValueError:
        raise ValueError("tls_fingerprint contains invalid hex")


def aligned_now_ms(interval):
    """当前时间按 interval 秒对齐（四舍五入），毫秒。"""
    step = max(1, int(interval)) * 1000
    now = int(time.time() * 1000)
    return (now + step // 2) // step * step


class Object(object):
    """一个已注册对象的句柄。"""

    def __init__(self, client, oid, interval, kinds, gen=0):
        self._c = client
        self.oid = oid
        self.interval = interval
        self._kinds = kinds
        self._gen = gen

    def push(self, values, ts_ms=None):
        """推一行。values 按指标集的字段顺序，None 表示这次没有这个字段。

        ts_ms 缺省时取当前时间按间隔对齐。
        """
        if ts_ms is None:
            ts_ms = aligned_now_ms(self.interval)
        mask = 0
        parts = []
        for i, kind in enumerate(self._kinds):
            v = values[i] if i < len(values) else None
            if v is None:
                continue
            if kind == GAUGE:
                parts.append(struct.pack("<d", float(v)))
            else:
                parts.append(struct.pack("<Q", max(0, int(v)) & 0xFFFFFFFFFFFFFFFF))
            mask |= 1 << i
        row = struct.pack("<IqQ", self.oid, int(ts_ms), mask) + b"".join(parts)
        self._c._push_row(row, self.oid, self._gen)

    def event(self, severity, code, text=""):
        self._c._push_event(self.oid, severity, code, text, self._gen)

    def gone(self):
        """注销这个对象（服务端立即把它退役）。之前推的数据会先发出去。"""
        self._c._gone(self.oid, self._gen)


class Client(object):
    def __init__(self, addr, source, host=None, token="", max_buffer=4 << 20,
                 tls=False, tls_fingerprint=None):
        """addr 是 "主机:端口" 或 (主机, 端口)。启动后台线程后立即返回，连不上会一直重试。

        max_buffer 是未确认数据的缓冲上限（字节），要装得下服务端一个落盘周期（默认 120 秒）
        再加同步时间的数据，每行约 20 + 8 × 字段数 字节；一个进程推上千个对象时要调大。
        tls 为 True 或提供 tls_fingerprint（格式 "sha256:<64-hex>"）时启用 TLS 加密传输；
        指定 tls_fingerprint 时以恒定时间校验服务端叶证书 DER 的 SHA-256 指纹（OT-S26）。
        """
        if isinstance(addr, str):
            h, _, p = addr.rpartition(":")
            addr = (h or addr, int(p) if h else DEFAULT_PORT)
        self._addr = addr
        self._source = source
        self._host = host or socket.gethostname()
        self._token = token
        self._max_buffer = max_buffer
        self._tls_fingerprint = _parse_sha256_pin(tls_fingerprint) if tls_fingerprint is not None else None
        self._tls = bool(tls) or (self._tls_fingerprint is not None)
        self._session = (int(time.time() * 1e9) ^ (os.getpid() << 40)) & 0xFFFFFFFFFFFFFFFF | 1

        self._cv = threading.Condition()
        self._schemas = []            # [(name, [Field])]
        self._objects = []            # [dict(key, sid, interval, ttl, attrs, alive, gen)]
        self._next_obj_gen = 1
        self._ctrl = bytearray()      # 本次连接上还没发的声明帧
        self._rows = []               # 还没封进帧的行
        self._queue = collections.deque()   # 已封好、等确认的帧：(序号, 字节)
        self._queue_bytes = 0
        self._gones = []              # 待发的注销：(对象编号, 要等到这个序号发出之后)
        self._next_seq = 1
        self._acked = 0
        self._connected = False
        self._stop = False
        self.dropped_frames = 0
        self.server_errors = 0
        self.last_error = ""
        self.clock_skew_ms = 0
        self._skew_warned = False

        self._thread = threading.Thread(target=self._worker, name="kestrel-client")
        self._thread.daemon = True
        self._thread.start()

    # ---- 调用方接口 ----

    def schema(self, name, fields):
        """声明一个指标集，返回它的编号。内容相同的重复声明得到同一个编号。"""
        fields = list(fields)
        if not 1 <= len(fields) <= 64:
            raise ValueError("a schema must have 1..64 fields")
        sig = (name, [(f.name, f.kind, f.unit, f.floor, f.flags) for f in fields])
        with self._cv:
            for i, (n, fs) in enumerate(self._schemas):
                if (n, [(f.name, f.kind, f.unit, f.floor, f.flags) for f in fs]) == sig:
                    return i + 1
            self._schemas.append((name, fields))
            sid = len(self._schemas)
            if self._connected:
                self._ctrl += self._schema_frame(sid)
                self._cv.notify_all()
            return sid

    def object(self, key, schema, interval=10, attrs=None, ttl=0):
        """注册一个对象，返回句柄。同一个键再注册一次会更新属性；已注销且 GONE 已刷出的空槽自动复用（OT-S08）。"""
        interval = max(1, int(interval))
        attrs = [(str(k), str(v)) for k, v in sorted((attrs or {}).items())]
        with self._cv:
            if not 1 <= schema <= len(self._schemas):
                raise ValueError("unknown schema id")
            kinds = [f.kind for f in self._schemas[schema - 1][1]]
            oid = None
            gen = None
            for i, o in enumerate(self._objects):
                if o["alive"] and o["key"] == key and o["sid"] == schema:
                    oid = i
                    gen = o["gen"]
                    self._objects[i] = dict(
                        key=key, sid=schema, interval=interval, ttl=int(ttl),
                        attrs=attrs, alive=True, gen=gen
                    )
                    break
            if oid is None:
                gen = self._next_obj_gen
                self._next_obj_gen += 1
                decl = dict(
                    key=key, sid=schema, interval=interval, ttl=int(ttl),
                    attrs=attrs, alive=True, gen=gen
                )
                pending_gone = set(g_oid for g_oid, _ in self._gones)
                for i, o in enumerate(self._objects):
                    if not o["alive"] and i not in pending_gone:
                        oid = i
                        self._objects[i] = decl
                        break
                if oid is None:
                    self._objects.append(decl)
                    oid = len(self._objects) - 1
            if self._connected:
                self._ctrl += self._object_frame(oid)
                self._cv.notify_all()
        return Object(self, oid, interval, kinds, gen)

    def event(self, severity, code, text=""):
        """推一条不属于任何对象的事件。"""
        self._push_event(OID_NONE, severity, code, text)

    def flush(self, timeout=300.0):
        """等到所有已推的数据都被服务端确认（落盘）。返回是否等到了。

        服务端每个落盘周期（默认 120 秒）才确认一次。
        """
        deadline = time.time() + timeout
        with self._cv:
            self._seal()
            self._cv.notify_all()
            while self._queue or self._rows:
                left = deadline - time.time()
                if left <= 0:
                    return False
                self._cv.wait(left)
            return True

    def stats(self):
        with self._cv:
            return dict(
                connected=self._connected,
                queued_frames=len(self._queue),
                queued_bytes=self._queue_bytes,
                dropped_frames=self.dropped_frames,
                acked_seq=self._acked,
                server_errors=self.server_errors,
                last_error=self.last_error,
                clock_skew_ms=self.clock_skew_ms,
            )

    def close(self, timeout=2.0):
        """让后台线程把手头的数据发出去后退出。不等确认。"""
        with self._cv:
            self._stop = True
            self._cv.notify_all()
        self._thread.join(timeout)

    # ---- 内部：以下方法都要求已持有 self._cv ----

    def _schema_frame(self, sid):
        name, fields = self._schemas[sid - 1]
        p = [struct.pack("<H", sid), _str(name), struct.pack("<H", len(fields))]
        for f in fields:
            p.append(_str(f.name))
            p.append(struct.pack("<BB", f.kind, f.flags))
            p.append(_str(f.unit))
            p.append(struct.pack("<d", f.floor))
        return _frame(_T_SCHEMA, b"".join(p))

    def _object_frame(self, oid):
        o = self._objects[oid]
        p = [struct.pack("<IH", oid, o["sid"]), _str(o["key"]),
             struct.pack("<IIH", o["interval"], o["ttl"], len(o["attrs"]))]
        for k, v in o["attrs"]:
            p.append(_str(k))
            p.append(_str(v))
        return _frame(_T_OBJECT, b"".join(p))

    def _enqueue(self, seq, data):
        self._queue.append((seq, data))
        self._queue_bytes += len(data)
        while self._queue_bytes > self._max_buffer and len(self._queue) > 1:
            _, old = self._queue.popleft()
            self._queue_bytes -= len(old)
            self.dropped_frames += 1

    def _seal(self):
        """把攒着的行封成 DATA 帧放进待确认队列。"""
        while self._rows:
            chunk = self._rows[:_ROWS_PER_FRAME]
            del self._rows[:_ROWS_PER_FRAME]
            seq = self._next_seq
            self._next_seq += 1
            self._enqueue(seq, _frame(_T_DATA, struct.pack("<QH", seq, len(chunk)) + b"".join(chunk)))

    def _ack(self, seq):
        while self._queue and self._queue[0][0] <= seq:
            _, old = self._queue.popleft()
            self._queue_bytes -= len(old)
        if seq > self._acked:
            self._acked = seq

    # ---- 内部：自己取锁 ----

    def _push_row(self, row, oid=None, gen=None):
        with self._cv:
            if oid is not None and gen is not None:
                if not (0 <= oid < len(self._objects)):
                    return
                o = self._objects[oid]
                if not o["alive"] or o.get("gen") != gen:
                    return
            self._rows.append(row)
            if len(self._rows) >= _ROWS_PER_FRAME:
                self._seal()
            self._cv.notify_all()

    def _push_event(self, oid, severity, code, text, gen=None):
        with self._cv:
            if oid != OID_NONE and gen is not None:
                if not (0 <= oid < len(self._objects)):
                    return
                o = self._objects[oid]
                if not o["alive"] or o.get("gen") != gen:
                    return
            # 先把攒着的行封帧，保持事件与数据的先后顺序。
            self._seal()
            seq = self._next_seq
            self._next_seq += 1
            payload = (struct.pack("<QIqB", seq, oid, int(time.time() * 1000), int(severity))
                       + _str(code) + _str(text))
            self._enqueue(seq, _frame(_T_EVENT, payload))
            self._cv.notify_all()

    def _gone(self, oid, gen=None):
        with self._cv:
            if not (0 <= oid < len(self._objects)):
                return
            o = self._objects[oid]
            if not o["alive"] or (gen is not None and o.get("gen") != gen):
                return
            self._seal()
            o["alive"] = False
            self._gones.append((oid, self._next_seq - 1))
            self._cv.notify_all()

    # ---- 后台线程 ----

    def _wrap_tls(self, sock):
        if self._tls_fingerprint is not None:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        else:
            ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        tls_sock = ctx.wrap_socket(sock, server_hostname=self._addr[0])
        if self._tls_fingerprint is not None:
            der = tls_sock.getpeercert(binary_form=True)
            if not der:
                try:
                    tls_sock.close()
                except OSError:
                    pass
                raise ssl.SSLError("server presented no TLS certificate")
            actual = hashlib.sha256(der).digest()
            if not hmac.compare_digest(actual, self._tls_fingerprint):
                try:
                    tls_sock.close()
                except OSError:
                    pass
                raise ssl.SSLError(
                    "TLS certificate fingerprint mismatch: got sha256:%s" % actual.hex()
                )
        return tls_sock

    def _worker(self):
        backoff = 1.0
        while True:
            with self._cv:
                if self._stop:
                    return
            began = time.time()
            sock = None
            err = ""
            try:
                sock = socket.create_connection(self._addr, timeout=5.0)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                if self._tls:
                    sock = self._wrap_tls(sock)
                if self._run_conn(sock):
                    return
            except (OSError, ValueError, struct.error) as e:
                err = str(e)
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
            with self._cv:
                self._connected = False
                del self._ctrl[:]
                if err:
                    self.last_error = err
                if time.time() - began > 60:
                    backoff = 1.0
                # 抖动 0–25%，免得大家同时重连。
                deadline = time.time() + backoff * (1.0 + (self._session ^ int(time.time() * 1000)) % 25 / 100.0)
                while not self._stop:
                    left = deadline - time.time()
                    if left <= 0:
                        break
                    self._cv.wait(left)
                if self._stop:
                    return
            backoff = min(backoff * 2, _MAX_BACKOFF)

    @staticmethod
    def _recv(sock, rbuf):
        """读一次。读到数据返回 True，超时返回 False，对端关闭抛 OSError。"""
        try:
            data = sock.recv(65536)
        except (socket.timeout, TimeoutError):
            return False
        if not data:
            raise OSError("closed by server")
        rbuf += data
        return True

    @staticmethod
    def _next_frame(rbuf):
        """从缓冲区头部取出一帧 (类型, 载荷)；不够一帧返回 None。"""
        if len(rbuf) < 4:
            return None
        (n,) = struct.unpack_from("<I", rbuf, 0)
        if n == 0 or n > _MAX_FRAME:
            raise ValueError("bad frame length %d" % n)
        if len(rbuf) < 4 + n:
            return None
        ty = rbuf[4]
        payload = bytes(rbuf[5:4 + n])
        del rbuf[:4 + n]
        return ty, payload

    def _run_conn(self, sock):
        """一次连接的全过程。返回 True 表示被要求停止；连接断了抛异常。"""
        hello = (struct.pack("<IH", MAGIC, PROTO_VERSION) + _str(self._source) + _str(self._host)
                 + struct.pack("<Q", self._session) + _str(self._token))
        sock.sendall(_frame(_T_HELLO, hello))

        # 等 WELCOME。
        rbuf = bytearray()
        sock.settimeout(0.2)
        started = time.time()
        last_seq = None
        server_time_ms = 0
        while last_seq is None:
            fr = self._next_frame(rbuf)
            if fr is not None:
                ty, payload = fr
                if ty == _T_WELCOME:
                    _, server_time_ms, last_seq = struct.unpack_from("<HqQ", payload, 0)
                    break
                if ty == _T_ERROR:
                    code, _ = struct.unpack_from("<HI", payload, 0)
                    raise OSError("server refused (code %d)" % code)
                raise ValueError("unexpected frame before WELCOME")
            if time.time() - started > 10.0:
                raise OSError("no WELCOME")
            with self._cv:
                if self._stop:
                    return True
            self._recv(sock, rbuf)

        skew_ms = (int(time.time() * 1000) - server_time_ms) if server_time_ms > 0 else 0
        warn_skew = False
        # 重新声明所有指标集和对象；之后的新声明走 _ctrl。
        with self._cv:
            self.clock_skew_ms = skew_ms
            if server_time_ms > 0 and abs(skew_ms) >= _CLOCK_SKEW_WARN_MS and not self._skew_warned:
                self._skew_warned = True
                warn_skew = True
            self._ack(last_seq)
            decls = bytearray()
            for sid in range(1, len(self._schemas) + 1):
                decls += self._schema_frame(sid)
            pending_gone = set(oid for oid, _ in self._gones)
            for oid, o in enumerate(self._objects):
                if o["alive"] or oid in pending_gone:
                    decls += self._object_frame(oid)
            del self._ctrl[:]
            self._connected = True
            self.last_error = ""
            sent_upto = self._acked      # 没确认的全部重发
            self._cv.notify_all()
        if warn_skew:
            sys.stderr.write("kestrel: warning: local clock skew vs server is %dms\n" % skew_ms)
        sock.settimeout(10.0)
        sock.sendall(bytes(decls))

        sock.settimeout(0.02)
        last_tx = time.time()
        while True:
            with self._cv:
                idle = (not self._rows and not self._ctrl and not self._gones
                        and (not self._queue or self._queue[-1][0] <= sent_upto))
                if idle and not self._stop:
                    self._cv.wait(0.2)
                self._seal()
                out = bytearray(self._ctrl)
                del self._ctrl[:]
                for seq, data in self._queue:
                    if seq > sent_upto:
                        out += data
                        sent_upto = seq
                # 注销要排在该对象最后一批数据之后；发送成功后再从 _gones 移除以供槽位安全复用。
                sent_gones = []
                for item in self._gones:
                    oid, barrier = item
                    if barrier <= sent_upto:
                        out += _frame(_T_GONE, struct.pack("<I", oid))
                        sent_gones.append(item)
                stop = self._stop
            if out:
                sock.settimeout(10.0)
                sock.sendall(bytes(out))
                if sent_gones:
                    with self._cv:
                        done_set = set(sent_gones)
                        self._gones = [it for it in self._gones if it not in done_set]
                sock.settimeout(0.02)
                last_tx = time.time()
            elif time.time() - last_tx > _PING_EVERY:
                sock.sendall(_frame(_T_PING, struct.pack("<Q", int(time.time() * 1000))))
                last_tx = time.time()
            if stop:
                return True

            if self._recv(sock, rbuf):
                reregistered = set()
                while True:
                    fr = self._next_frame(rbuf)
                    if fr is None:
                        break
                    ty, payload = fr
                    if ty == _T_ACK:
                        (seq,) = struct.unpack_from("<Q", payload, 0)
                        with self._cv:
                            self._ack(seq)
                            self._cv.notify_all()
                    elif ty == _T_ERROR:
                        code, ref, mlen = struct.unpack_from("<HIH", payload, 0)
                        msg = payload[8:8 + mlen].decode("utf-8", "replace")
                        with self._cv:
                            self.server_errors += 1
                            self.last_error = "server error %d (ref %d): %s" % (code, ref, msg)
                            if (code == _ERR_UNKNOWN_OBJECT
                                    and ref not in reregistered
                                    and 0 <= ref < len(self._objects)
                                    and self._objects[ref]["alive"]):
                                o = self._objects[ref]
                                self._ctrl += self._schema_frame(o["sid"])
                                self._ctrl += self._object_frame(ref)
                                reregistered.add(ref)
                                self._cv.notify_all()
