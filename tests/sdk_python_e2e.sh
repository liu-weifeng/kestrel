#!/bin/bash
# Python SDK 端到端验证（xvirt-architecture.md §16.3.8 K0）：
#   口令错误被拒 → 正确口令下声明指标集、注册对象（带属性）、推送、flush 等确认 →
#   kill -9 服务端再起，SDK 自动重连、重新声明、重发未确认数据，原始层不断 →
#   gone() 注销后对象退役。
#
# 用法：tests/sdk_python_e2e.sh [数据目录]   （先 cargo build --release --bins；要 curl 和 python3）
# 数据目录默认 /tmp/kestrel-sdk-py-e2e，每次运行前清空。端口用 17420 / 17421，不碰正式端口与 e2e.sh。
set -u
cd "$(dirname "$0")/.."
DATA=${1:-/tmp/kestrel-sdk-py-e2e}
PORT=17420
HTTP=17421
TOKEN=sdk-e2e-secret
BIN=target/release
API="http://127.0.0.1:$HTTP/api/v1"
FAILS=0

[ -x $BIN/kestreld ] || { echo "先 cargo build --release --bins"; exit 2; }
rm -rf "$DATA"; mkdir -p "$DATA"

ok()   { echo "  ok   $*"; }
bad()  { echo "  FAIL $*"; FAILS=$((FAILS + 1)); }

echo "== 单测：UNKNOWN_OBJECT (code=4) 同连接自动重注册 & GONE 槽位复用 (OT-S08)"
if SDK_DIR="$PWD/sdk/python" python3 - <<'UNIT_PY'
import os, socket, struct, sys, threading, time
sys.path.insert(0, os.environ["SDK_DIR"])
import kestrel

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
    def next_fr():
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

    ty, _ = next_fr()
    assert ty == 1, f"expected HELLO, got {ty}"
    # Send WELCOME
    welcome = struct.pack("<HqQ", 1, int(time.time() * 1000), 0)
    conn.sendall(struct.pack("<IB", len(welcome) + 1, 0x81) + welcome)

    sent_unknown = False
    while True:
        ty, pl = next_fr()
        if ty is None:
            break
        events.append((ty, pl))
        if ty == 4 and not sent_unknown:
            sent_unknown = True
            # Reply ERROR code=4 (UNKNOWN_OBJECT), ref=0 on the SAME connection
            msg = b"retired"
            err_pl = struct.pack("<HIH", 4, 0, len(msg)) + msg
            conn.sendall(struct.pack("<IB", len(err_pl) + 1, 0x8E) + err_pl)
        elif ty == 3 and sent_unknown:
            # Saw automatic OBJECT re-registration on the same connection!
            oid, sid = struct.unpack_from("<IH", pl, 0)
            if oid == 0 and sid == 1:
                done_ev.set()
        elif ty == 6:
            # Saw GONE frame
            pass
    conn.close()

t = threading.Thread(target=mock_server, daemon=True)
t.start()

c = kestrel.Client(f"127.0.0.1:{port}", source="unit-test")
sid = c.schema("vm.u", [kestrel.gauge("cpu", "%")])
o1 = c.object("vm/one", sid, interval=1)
assert o1.oid == 0
time.sleep(0.15)
o1.push([42.0])
assert done_ev.wait(3.0), f"timed out waiting for UNKNOWN_OBJECT auto-re-registration; frames={ [x[0] for x in events] }"

# Verify SCHEMA(2) + OBJECT(3) were sent AFTER DATA(4) on the same connection
tys = [x[0] for x in events]
data_idx = tys.index(4)
after = tys[data_idx + 1:]
assert 2 in after and 3 in after, f"expected SCHEMA+OBJECT after UNKNOWN_OBJECT, got {tys}"

# Verify dead-slot reuse after GONE is flushed
o1.gone()
deadline = time.time() + 2.0
while time.time() < deadline:
    if any(x[0] == 6 for x in events):
        break
    time.sleep(0.02)
time.sleep(0.05)
o2 = c.object("vm/two", sid, interval=1)
assert o2.oid == 0, f"expected dead slot 0 to be reused after GONE flush, got oid={o2.oid}"
assert len(c._objects) == 1, f"expected _objects len 1, got {len(c._objects)}"
c.close()
srv.close()
UNIT_PY
then
    ok "UNKNOWN_OBJECT 同连接自动重注册 & GONE 槽位复用通过"
else
    bad "UNKNOWN_OBJECT 单测失败"
fi
# check 描述 URL 'python 表达式（变量 j 是返回的 JSON）'
check() {
    local out
    out=$(curl -s --max-time 10 "$2" | python3 -c "
import json, sys
j = json.load(sys.stdin)
r = ($3)
print(r)
sys.exit(0 if r else 1)" 2>&1)
    if [ $? -eq 0 ]; then ok "$1 ($out)"; else bad "$1: $out"; fi
}

start_server() {
    $BIN/kestreld --data "$DATA" --listen 127.0.0.1:$PORT --http 127.0.0.1:$HTTP \
        token=$TOKEN flush_interval=5 startup_grace=20 >>"$DATA/kestreld.log" 2>&1 &
    SRV=$!
    sleep 1
}

# 生产者：后台 python 进程，用文件控制阶段（不引入任何依赖）。
#   $DATA/phase = run   每秒推一行
#   $DATA/phase = gone  调 gone() 后 flush，写 $DATA/gone.done
#   $DATA/phase = stop  close 退出
cat >"$DATA/producer.py" <<'PYEOF'
import os, sys, threading, time
sys.path.insert(0, os.environ["SDK_DIR"])
import kestrel

data, port, token = os.environ["DATA"], os.environ["PORT"], os.environ["TOKEN"]
out = open(os.path.join(data, "producer.out"), "a", buffering=1)

def phase():
    try:
        return open(os.path.join(data, "phase")).read().strip()
    except OSError:
        return "run"

# 1) 错误口令：连不上，last_error 说明被拒，服务端没有任何对象
bad = kestrel.Client("127.0.0.1:" + port, source="sdk-e2e-bad", token="wrong")
sid = bad.schema("t.v1", [kestrel.gauge("v", "", floor=1)])
bad.object("tbad/x", sid, interval=1).push([1.0])
time.sleep(3)
st = bad.stats()
out.write("BAD connected=%s last_error=%s\n" % (st["connected"], st["last_error"]))
bad.close()

# 2) 正确口令：独立采集线程每秒推一行，避免主线程调 flush() 等落盘时停拍造成人为缺口
c = kestrel.Client("127.0.0.1:" + port, source="sdk-e2e", token=token)
sid = c.schema("t.v1", [kestrel.gauge("v", "", floor=1), kestrel.counter("n", "")])
obj = c.object("t/a", sid, interval=1, attrs={"host": "h1", "role": "sdk-e2e"})
stop_push = threading.Event()

def pusher():
    i = 0
    next_t = int(time.time())
    while not stop_push.is_set():
        i += 1
        obj.push([float(i % 7), i * 10], ts_ms=next_t * 1000)
        next_t += 1
        wait_s = max(0.0, next_t - time.time())
        if stop_push.wait(wait_s):
            break

pt = threading.Thread(target=pusher, daemon=True)
pt.start()

while True:
    p = phase()
    if p == "flush":
        out.write("FLUSH %s\n" % c.flush(timeout=60))
        open(os.path.join(data, "flush.done"), "w").close()
        open(os.path.join(data, "phase"), "w").write("run")
    elif p == "gone":
        stop_push.set()
        pt.join(timeout=2.0)
        obj.gone()
        out.write("GONE_FLUSH %s\n" % c.flush(timeout=60))
        open(os.path.join(data, "gone.done"), "w").close()
        open(os.path.join(data, "phase"), "w").write("idle")
    elif p == "stop":
        stop_push.set()
        pt.join(timeout=2.0)
        st = c.stats()
        out.write("FINAL %s\n" % st)
        c.close()
        break
    else:
        time.sleep(0.2)
PYEOF

wait_file() {  # wait_file 文件 超时秒
    local i=0
    while [ ! -e "$1" ] && [ $i -lt "$2" ]; do sleep 1; i=$((i + 1)); done
    [ -e "$1" ]
}
do_flush() {
    rm -f "$DATA/flush.done"; echo flush >"$DATA/phase"
    wait_file "$DATA/flush.done" 70 || bad "flush 在 70 秒内没有返回"
}

echo "== 启动（口令 $TOKEN）"
start_server
echo run >"$DATA/phase"
SDK_DIR="$PWD/sdk/python" DATA="$DATA" PORT=$PORT TOKEN=$TOKEN python3 "$DATA/producer.py" >"$DATA/producer.log" 2>&1 &
PROD=$!
trap 'echo stop >"$DATA/phase"; kill $PROD $SRV 2>/dev/null' EXIT

echo "== 错误口令"
sleep 5
if grep -q "^BAD connected=False last_error=.*refused" "$DATA/producer.out" 2>/dev/null; then
    ok "错误口令被拒（$(grep '^BAD' "$DATA/producer.out")）"
else
    bad "错误口令没有被拒：$(cat "$DATA/producer.out" 2>/dev/null)"
fi
check "错误口令的对象没有注册上" "$API/objects?class=tbad" "j['total'] == 0"

echo "== 正确口令：推 15 秒后 flush"
sleep 15
do_flush
grep -q "^FLUSH True" "$DATA/producer.out" && ok "flush 等到了确认" || bad "flush 没等到确认：$(tail -2 "$DATA/producer.out")"
check "对象已注册、在线、属性带上了" "$API/objects?class=t&schema=1" \
    "j['total'] == 1 and j['objects'][0]['key'] == 't/a' and j['objects'][0]['state'] == 'live' and j['objects'][0]['attrs'].get('role') == 'sdk-e2e' and j['objects'][0]['source'] == 'sdk-e2e' and len(j['objects'][0]['fields']) == 2"
check "latest 有值" "$API/latest?class=t&field=v" "j['total'] == 1 and len(j['values']) == 1"
check "series：原始层有点，累计量已换成速率（每拍 +10 → 10/s）" "$API/series?key=t/a&from=-12&to=-2&fields=v,n" \
    "j['raw'] and len(j['t']) >= 8 and all(v == 10 for v in j['fields'][1]['v'] if v is not None)"
check "没有被拒收的行" "$API/stats" "j['rows_rejected'] == 0 and j['io_errors'] == 0"

echo "== kill -9 服务端，3 秒后重启；SDK 应自动重连并重发"
kill -9 $SRV; wait $SRV 2>/dev/null
sleep 3
start_server
sleep 20
do_flush
grep -c "^FLUSH True" "$DATA/producer.out" | grep -q "^2$" && ok "重启后 flush 等到了确认" || bad "重启后 flush 没等到确认：$(tail -2 "$DATA/producer.out")"
check "重启后：对象回来了，仍在线" "$API/objects?class=t" "j['total'] == 1 and j['objects'][0]['state'] == 'live'"
# 重启前后约 45 秒，1 秒一个点：崩溃前没落盘的由 SDK 重发补上，原始层应该连续（允许两头各缺几个点）。
check "重启后：原始层连续" "$API/series?key=t/a&from=-40&to=-3&tier=0&fields=v" \
    "len(j['t']) >= 34 and all(b - a == 1 for a, b in zip(j['t'], j['t'][1:]))"
check "重启后：没有被拒收的行" "$API/stats" "j['rows_rejected'] == 0 and j['io_errors'] == 0"

echo "== gone() 注销"
rm -f "$DATA/gone.done"; echo gone >"$DATA/phase"
wait_file "$DATA/gone.done" 70 || bad "gone 后 flush 在 70 秒内没有返回"
sleep 2
check "注销后对象退役并改名让出原键" "$API/objects?class=t" \
    "j['total'] == 1 and j['objects'][0]['state'] == 'retired' and j['objects'][0]['key'] == 't/a#1'"
check "注销后原键已释放" "$API/series?key=t/a&from=-120&tier=0&fields=v" "'error' in j"
check "注销后按退役键与对象 id 历史仍可查" "$API/series?id=1&from=-120&tier=0&fields=v" "len(j['t']) >= 30"
check "注销后按 t/a#1 键历史仍可查" "$API/series?key=t/a%231&from=-120&tier=0&fields=v" "len(j['t']) >= 30"

echo stop >"$DATA/phase"
wait $PROD 2>/dev/null
grep "^FINAL" "$DATA/producer.out" | grep -q "'dropped_frames': 0" && ok "SDK 没有丢帧" || bad "SDK 丢帧或没正常退出：$(grep '^FINAL' "$DATA/producer.out")"

echo "== SIGTERM 正常退出"
kill -TERM $SRV
for i in 1 2 3 4 5 6 7 8 9 10; do kill -0 $SRV 2>/dev/null || break; sleep 1; done
kill -0 $SRV 2>/dev/null && bad "kestreld 10 秒内没退出" || ok "kestreld 已退出"
trap - EXIT

echo
if [ $FAILS -eq 0 ]; then echo "全部通过"; else echo "失败 $FAILS 项（日志：$DATA）"; fi
exit $FAILS
