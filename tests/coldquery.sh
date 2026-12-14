#!/bin/bash
# 冷查询不挡主循环（设计 §8、§12.3）：边收数边对很多对象发页缓存没命中的 series 查询，
# 看单个查询多慢、主循环在单个查询请求上最多被占多久、期间收数有没有受影响。
#
# 用法：tests/coldquery.sh [数据目录] [对象数] [字段数] [间隔秒] [攒数据秒数] [查询个数] [并发数]
# 默认：/tmp/kestrel-cold 2000 16 1 300 200 8。要 root（清页缓存）。端口 17410 / 17411。跑完删数据目录。
# 间隔要明显短于一轮查询的总时长（几秒），否则「期间收下多少行」正好落在两拍之间，看不出东西。
# 环境变量 KESTRELD_ARGS 里的 键=值 原样传给 kestreld，例如 KESTRELD_ARGS="query_threads=4"。
set -u
cd "$(dirname "$0")/.."
DATA=${1:-/tmp/kestrel-cold}
N=${2:-2000}
F=${3:-16}
IV=${4:-1}
DUR=${5:-300}
Q=${6:-200}
CONC=${7:-8}
PORT=17410
HTTP=17411
BIN=target/release
API="http://127.0.0.1:$HTTP/api/v1"

[ -x $BIN/kestreld ] && [ -x $BIN/examples/hostpush ] || { echo "先 cargo build --release --bins --examples"; exit 2; }
[ "$(id -u)" = 0 ] || { echo "要 root（清页缓存）"; exit 2; }
rm -rf "$DATA"; mkdir -p "$DATA"

stat_field() { curl -s --max-time 20 "$API/stats" | python3 -c "import json,sys; print(json.load(sys.stdin)['$1'])" 2>/dev/null; }

$BIN/kestreld --data "$DATA" --listen 127.0.0.1:$PORT --http 127.0.0.1:$HTTP allow_insecure_no_auth=true ${KESTRELD_ARGS:-} >>"$DATA/kestreld.log" 2>&1 &
SRV=$!
sleep 1
$BIN/examples/hostpush 127.0.0.1:$PORT --interval $IV --objects $N --fields $F >"$DATA/hostpush.log" 2>&1 &
PUSH=$!
trap 'kill $PUSH $SRV 2>/dev/null' EXIT

echo "== $N 个对象 × $F 个字段，间隔 ${IV}s，先攒 ${DUR}s 数据；然后 $Q 个查询、并发 $CONC${KESTRELD_ARGS:+，kestreld 参数：$KESTRELD_ARGS}"
sleep "$DUR"

# 均匀抽 Q 个对象，各查一次原始层全部字段。
URLS="$DATA/urls.txt"
awk -v n="$N" -v q="$Q" -v api="$API" -v span="$DUR" 'BEGIN { for (i = 0; i < q; i++) printf "%s/series?key=sim/%d&from=-%d&tier=0\n", api, int(i * n / q), span }' >"$URLS"

run_round() {
    local name=$1 r0 t0 t1
    r0=$(stat_field rows_ok); t0=$(date +%s.%N)
    xargs -P "$CONC" -n 1 curl -s -o /dev/null --max-time 120 -w '%{time_total} %{http_code} %{size_download}\n' <"$URLS" >"$DATA/times.txt"
    t1=$(date +%s.%N)
    awk -v name="$name" -v wall="$(echo "$t1 - $t0" | bc)" '
        { n++; s += $1; if ($1 > m) m = $1; if ($2 != 200) bad++; if ($3 < 200) small++ }
        END { printf "%s：%d 个查询共 %.1f 秒；单个平均 %.1f ms，最慢 %.1f ms；非 200 的 %d 个，返回不足 200 字节的 %d 个\n", name, n, wall, s / n * 1000, m * 1000, bad, small }' "$DATA/times.txt"
    echo "  期间收下 $(( $(stat_field rows_ok) - r0 )) 行（按间隔应约 $(echo "($t1 - $t0) * ($N + 1) / $IV" | bc) 行）"
}

sync; echo 3 > /proc/sys/vm/drop_caches
run_round "冷（刚清过页缓存）"
echo "  服务端：交给查询线程 $(stat_field queries_async) 个，最慢一个 $(stat_field query_ms_max) ms；主循环在单个查询请求上最多被占 $(stat_field http_main_ms_max) ms"
run_round "热（紧接着再查一遍）"
echo "  服务端：交给查询线程 $(stat_field queries_async) 个，还没答完 $(stat_field queries_pending) 个"
echo "被拒收的行 $(stat_field rows_rejected)，IO 错误 $(stat_field io_errors)；落盘最慢 $(stat_field flush_ms_max) ms，维护最慢 $(stat_field tick_ms_max) ms"
sleep $((IV + 2))
echo "hostpush：$(tail -1 "$DATA/hostpush.log")"

kill $PUSH; kill -TERM $SRV; wait $SRV 2>/dev/null
trap - EXIT
rm -rf "$DATA"
echo "完成"
