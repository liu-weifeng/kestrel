#!/bin/bash
# 端到端验证（设计 §12 第 2–4 步）：
#   起 kestreld 和 hostpush（1 秒间隔，100 个模拟对象）→ 查各查询接口 → kill -9 服务端再起，
#   确认底层自动重连、数据不断、聚合层没有重复计数 → 确认突发片段 → SIGTERM 正常退出。
#
# 用法：tests/e2e.sh [数据目录]     （先 cargo build --release --bins --examples；要 curl 和 python3）
# 数据目录默认 /tmp/kestrel-e2e，每次运行前清空。端口用 17410 / 17411，不碰正式端口。
set -u
cd "$(dirname "$0")/.."
DATA=${1:-/tmp/kestrel-e2e}
PORT=17410
HTTP=17411
BIN=target/release
API="http://127.0.0.1:$HTTP/api/v1"
FAILS=0

[ -x $BIN/kestreld ] || { echo "先 cargo build --release --bins --examples"; exit 2; }
[ -x $BIN/examples/hostpush ] || { echo "先 cargo build --release --bins --examples"; exit 2; }
rm -rf "$DATA"; mkdir -p "$DATA"

ok()   { echo "  ok   $*"; }
bad()  { echo "  FAIL $*"; FAILS=$((FAILS + 1)); }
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
        allow_insecure_no_auth=true flush_interval=5 startup_grace=20 \
        class.sim.raw_span=3600 class.sim.tiers=60:120,300:288 class.sim.burst_keep_days=0 class.sim.burst_file_max=0 >>"$DATA/kestreld.log" 2>&1 &
    SRV=$!
    sleep 1
}

HOST=$(cat /proc/sys/kernel/hostname)
echo "== 启动"
start_server
$BIN/examples/hostpush 127.0.0.1:$PORT --interval 1 --objects 100 >"$DATA/hostpush.log" 2>&1 &
PUSH=$!
trap 'kill $PUSH $SRV 2>/dev/null' EXIT

echo "== 等 55 秒攒数据（模拟对象 sim/36 在第 31 拍、sim/35 在第 44 拍各有一个尖峰）"
sleep 55

echo "== 查询接口"
check "stats：101 个在线对象，有确认" "$API/stats" \
    "j['objects_live'] == 101 and j['acks'] > 0 and j['rows_rejected'] == 0 and j['io_errors'] == 0 and j['rows_ok']"
check "objects：按类别筛选" "$API/objects?class=sim&limit=3&schema=1" \
    "j['total'] == 100 and len(j['objects']) == 3 and len(j['objects'][0]['fields']) == 3"
check "objects：按属性筛选" "$API/objects?attr.group=sim&class=host" "j['total'] == 0"
check "series：主机原始层" "$API/series?key=host/$HOST&from=-40&fields=cpu_pct,mem_used" \
    "j['raw'] and j['step'] == 1 and len(j['t']) >= 35 and len(j['fields']) == 2 and len(j['fields'][1]['v']) == len(j['t'])"
check "series：累计量换成速率（每拍 +100，1 秒间隔 → 100/s）" "$API/series?key=sim/0&from=-20&fields=ticks" \
    "all(v == 100 for v in j['fields'][0]['v'])"
check "series：未知字段报 400" "$API/series?key=sim/0&fields=nope" "'error' in j"
check "latest：排行" "$API/latest?class=sim&field=value&limit=5" \
    "j['total'] == 100 and len(j['values']) == 5 and j['values'][0]['v'] >= j['values'][4]['v']"
check "bursts：sim/36 的尖峰按原始分辨率留下了" "$API/bursts?key=sim/36" \
    "len(j['bursts']) == 1 and j['bursts'][0]['triggered'] == ['value'] and max(x for x in j['bursts'][0]['fields'][0]['v'] if x is not None) > 400 and j['bursts'][0]['points'] >= 15"
check "bursts：sim/35 也有" "$API/bursts?key=sim/35&data=0" "len(j['bursts']) == 1 and 'fields' not in j['bursts'][0]"
check "bursts：没尖峰的对象没有片段" "$API/bursts?key=sim/0" "len(j['bursts']) == 0"
check "events：有启动事件、突发事件、状态变化事件" "$API/events?from=-120&limit=5000" \
    "{'hostpush.start', 'burst', 'state'} <= set(e['code'] for e in j['events'])"

echo "== kill -9 服务端，3 秒后重启"
kill -9 $SRV; wait $SRV 2>/dev/null
sleep 3
start_server
echo "== 等 30 秒（底层重连、重发、再落盘几轮）"
sleep 30

check "重启后：对象都回来了，没有被拒收的行" "$API/stats" \
    "j['objects_live'] == 101 and j['acks'] > 0 and j['rows_rejected'] == 0 and j['io_errors'] == 0"
# 重启前后共约 90 秒，1 秒一个点：原始层应该连续，没有缺口（允许丢开头结尾各几个点）。
check "重启后：原始层连续，崩溃前没落盘的由底层重发补上" "$API/series?key=sim/7&from=-80&to=-2&tier=0&fields=value" \
    "len(j['t']) >= 76 and all(b - a == 1 for a, b in zip(j['t'], j['t'][1:]))"
check "重启后：1 分钟层没有重复计数（每桶至多 60 个点）且总点数与原始层一致" \
    "$API/series?key=sim/7&from=-3600&tier=1&fields=value" \
    "max(j['fields'][0]['count']) <= 60 and len(j['t']) >= 2"
RAW=$(curl -s "$API/series?key=sim/7&from=-3600&tier=0&fields=value" | python3 -c "
import json, sys
j = json.load(sys.stdin); print(len(j['t']), j['t'][0], j['t'][-1])")
AGG=$(curl -s "$API/series?key=sim/7&from=-3600&tier=1&fields=value" | python3 -c "
import json, sys
j = json.load(sys.stdin); print(sum(j['fields'][0]['count']))")
set -- $RAW
# 两次查询之间可能又进来一两个点。
if [ "$AGG" -ge "$1" ] && [ "$AGG" -le $(($1 + 3)) ]; then ok "聚合层点数 $AGG 与原始层 $1 一致"; else bad "聚合层点数 $AGG，原始层 $1"; fi
check "重启后：重启前的突发片段还在" "$API/bursts?key=sim/36&data=0" "len(j['bursts']) >= 1"
check "重启后：累计量只在重启处缺一个点" "$API/series?key=sim/7&from=-80&to=-2&tier=0&fields=ticks" \
    "sum(1 for v in j['fields'][0]['v'] if v is None) <= 1 and all(v == 100 for v in j['fields'][0]['v'] if v is not None)"

check "读文件的查询走了查询线程，且都答完了" "$API/stats" "j['queries_async'] >= 5 and j['queries_pending'] == 0"

# sim 类有自己的保留设置（见 start_server），数据应在它自己的目录里；host 类用全局的。
if ls "$DATA"/seg/class/sim/raw/*.log >/dev/null 2>&1 && ls "$DATA"/seg/raw/*.log >/dev/null 2>&1 && [ ! -d "$DATA/seg/class/sim/a3600" ]; then
    ok "按类别的保留设置：sim 类的数据在 seg/class/sim 下，只有配置的两层聚合"
else
    bad "按类别的保留设置：目录不对：$(ls "$DATA/seg" "$DATA/seg/class/sim" 2>&1 | tr '\n' ' ')"
fi
check "sim 类没有 1 小时层（tier=3 报错），host 类有" "$API/series?key=sim/7&tier=3" "'error' in j"
check "host 类的 1 小时层查得到" "$API/series?key=host/$HOST&tier=3&from=-3600" "j['step'] == 3600"

echo "== 停掉 hostpush，对象应在失联时限（30 秒）后判失联"
kill $PUSH; wait $PUSH 2>/dev/null
sleep 42
check "失联：对象转为失联并释放内存" "$API/stats" "j['objects_stale'] == 101 and j['objects_loaded'] == 0"
check "失联：历史仍可查" "$API/series?key=sim/7&from=-200&tier=1&fields=value" "len(j['t']) >= 2"

echo "== SIGTERM 正常退出"
kill -TERM $SRV
for i in 1 2 3 4 5 6 7 8 9 10; do kill -0 $SRV 2>/dev/null || break; sleep 1; done
if kill -0 $SRV 2>/dev/null; then bad "10 秒内没退出"; else ok "已退出"; fi
trap - EXIT

echo "== 资源"
du -sh "$DATA/seg" | sed 's/^/  段存储占用 /'
echo "== 服务端日志尾部"; tail -5 "$DATA/kestreld.log" | sed 's/^/  /'
echo
if [ $FAILS -eq 0 ]; then echo "全部通过"; else echo "$FAILS 项失败"; fi
exit $FAILS
