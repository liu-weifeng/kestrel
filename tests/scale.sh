#!/bin/bash
# 规模测试（设计 §12 第 5 步）：N 个模拟对象 × F 个字段，看 kestreld 的内存、CPU、落盘量、
# 查询耗时，以及 kill -9 之后重启恢复要多久。
#
# 用法：tests/scale.sh [数据目录] [对象数] [字段数] [间隔秒] [运行秒数]
# 默认：/tmp/kestrel-scale 10000 16 10 720。数据目录每次运行前清空。端口 17410 / 17411。
# 环境变量 KESTRELD_ARGS 里的 键=值 原样传给 kestreld，例如 KESTRELD_ARGS="flush_interval=120"。
set -u
cd "$(dirname "$0")/.."
DATA=${1:-/tmp/kestrel-scale}
N=${2:-10000}
F=${3:-16}
IV=${4:-10}
DUR=${5:-720}
PORT=17410
HTTP=17411
BIN=target/release
API="http://127.0.0.1:$HTTP/api/v1"

[ -x $BIN/kestreld ] && [ -x $BIN/examples/hostpush ] || { echo "先 cargo build --release --bins --examples"; exit 2; }
rm -rf "$DATA"; mkdir -p "$DATA"
DEV=$(basename "$(readlink -f "$(df --output=source "$DATA" | tail -1)")")
TICK=$(getconf CLK_TCK)

stat_field() { curl -s --max-time 20 "$API/stats" | python3 -c "import json,sys; print(json.load(sys.stdin)['$1'])" 2>/dev/null; }
cpu_ticks()  { awk '{print $14 + $15}' /proc/$1/stat; }
rss_kb()     { awk '/^VmRSS/ {print $2}' /proc/$1/status; }
hwm_kb()     { awk '/^VmHWM/ {print $2}' /proc/$1/status; }
wbytes()     { awk '/^write_bytes/ {print $2}' /proc/$1/io; }
dev_sectors(){ awk -v d="$DEV" '$3 == d {print $10}' /proc/diskstats; }
# 请求耗时（毫秒）与返回字节数
timeit()     { curl -s -o /dev/null --max-time 60 -w '%{time_total} %{size_download}' "$1" | awk '{printf "%.1f ms, %d 字节", $1 * 1000, $2}'; }

start_server() {
    $BIN/kestreld --data "$DATA" --listen 127.0.0.1:$PORT --http 127.0.0.1:$HTTP allow_insecure_no_auth=true ${KESTRELD_ARGS:-} >>"$DATA/kestreld.log" 2>&1 &
    SRV=$!
}

echo "== $N 个对象 × $F 个字段，间隔 ${IV}s，运行 ${DUR}s，数据目录 $DATA（设备 $DEV）${KESTRELD_ARGS:+，kestreld 参数：$KESTRELD_ARGS}"
start_server
sleep 1
T_START=$(date +%s.%N)
$BIN/examples/hostpush 127.0.0.1:$PORT --interval $IV --objects $N --fields $F >"$DATA/hostpush.log" 2>&1 &
PUSH=$!
trap 'kill $PUSH $SRV 2>/dev/null' EXIT

# 注册：等所有对象都在线（每个对象要建一个文件）。
for i in $(seq 1 300); do
    [ "$(stat_field objects_live)" = "$((N + 1))" ] && break
    sleep 0.5
done
echo "注册 $((N + 1)) 个对象用时 $(echo "$(date +%s.%N) - $T_START" | bc | xargs printf '%.1f') 秒"

C0=$(cpu_ticks $SRV); W0=$(wbytes $SRV); S0=$(dev_sectors); R0=$(stat_field rows_ok); T0=$(date +%s)
PC0=$(cpu_ticks $PUSH)
printf '%6s %9s %8s %12s %12s %10s %10s\n' 秒 RSS_MB CPU% 进程写MB 设备写MB 落盘ms syncfs_ms
ELAPSED=0
while [ $ELAPSED -lt $DUR ]; do
    sleep 60
    ELAPSED=$(( $(date +%s) - T0 ))
    printf '%6d %9.1f %8.2f %12.1f %12.1f %10s %10s\n' $ELAPSED \
        "$(echo "$(rss_kb $SRV) / 1024" | bc -l)" \
        "$(echo "($(cpu_ticks $SRV) - $C0) * 100 / $TICK / $ELAPSED" | bc -l)" \
        "$(echo "($(wbytes $SRV) - $W0) / 1048576" | bc -l)" \
        "$(echo "($(dev_sectors) - $S0) * 512 / 1048576" | bc -l)" \
        "$(stat_field flush_ms_last)" "$(stat_field sync_ms_last)"
done

ROWS=$(( $(stat_field rows_ok) - R0 ))
echo
echo "== 汇总（${ELAPSED}s）"
echo "收下 $ROWS 行，即每秒 $(echo "$ROWS * $F / $ELAPSED" | bc) 个值"
echo "kestreld：RSS $(echo "$(rss_kb $SRV) / 1024" | bc) MB（峰值 $(echo "$(hwm_kb $SRV) / 1024" | bc) MB），折合每对象 $(echo "$(rss_kb $SRV) / ($N + 1)" | bc -l | xargs printf '%.1f') KB"
echo "kestreld：CPU 平均 $(echo "($(cpu_ticks $SRV) - $C0) * 100 / $TICK / $ELAPSED" | bc -l | xargs printf '%.2f')% 单核；hostpush $(echo "($(cpu_ticks $PUSH) - $PC0) * 100 / $TICK / $ELAPSED" | bc -l | xargs printf '%.2f')%"
echo "进程写入 $(echo "($(wbytes $SRV) - $W0) / $ELAPSED / 1024" | bc) KB/s；设备 $DEV 实际写入 $(echo "($(dev_sectors) - $S0) * 512 / $ELAPSED / 1024" | bc) KB/s（含文件系统日志）"
echo "落盘（写文件）最慢 $(stat_field flush_ms_max) ms，syncfs 最慢 $(stat_field sync_ms_max) ms"
echo "被拒收的行 $(stat_field rows_rejected)，IO 错误 $(stat_field io_errors)，突发片段 $(stat_field bursts)，事件 $(stat_field events)"
echo "hostpush：$(tail -1 "$DATA/hostpush.log")"
echo "段存储：追加 $(( $(stat_field seg_bytes_appended) / 1048576 )) MB，封存 $(stat_field seg_seals) 次共重写 $(( $(stat_field seg_bytes_sealed) / 1048576 )) MB，现有窗口 $(stat_field seg_windows) 个（未封存 $(stat_field seg_windows_open) 个）；主循环里的维护最慢一次停顿 $(stat_field tick_ms_max) ms；后台封存最慢一次 $(stat_field seal_ms_max) ms"
echo "文件：段存储 $(du -sh "$DATA/seg" | cut -f1)，事件日志 $(du -sh "$DATA/events" | cut -f1)，注册表 $(du -h "$DATA/registry.log" | cut -f1)"

echo
echo "== 查询耗时"
echo "stats                      $(timeit "$API/stats")"
echo "objects（全部）            $(timeit "$API/objects")"
echo "objects（class=host）      $(timeit "$API/objects?class=host")"
echo "latest（1 万对象里取前 10）$(timeit "$API/latest?class=sim&field=value&limit=10")"
echo "series 原始层 10 分钟 1 字段 $(timeit "$API/series?key=sim/$((N / 2))&from=-600&tier=0&fields=value")"
echo "series 原始层 10 分钟全部字段 $(timeit "$API/series?key=sim/$((N / 3))&from=-600&tier=0")"
echo "series 1 分钟层 1 天 1 字段  $(timeit "$API/series?key=sim/$((N / 4))&from=-86400&tier=1&fields=value")"
echo "bursts                     $(timeit "$API/bursts?key=sim/36")"
echo "events 最近 10 分钟        $(timeit "$API/events?from=-600&limit=100000")"

echo
echo "== kill -9 后重启恢复"
kill -9 $SRV; wait $SRV 2>/dev/null
start_server
T1=$(date +%s.%N)
for i in $(seq 1 600); do
    [ "$(stat_field objects_loaded)" = "$((N + 1))" ] && break
    sleep 0.5
done
echo "重启到 $((N + 1)) 个对象全部加载回来用时 $(echo "$(date +%s.%N) - $T1" | bc | xargs printf '%.1f') 秒（含底层的重连退避）"
sleep $((IV * 4 + 35))
echo "重启后：被拒收的行 $(stat_field rows_rejected)，重复（去重掉的）行 $(stat_field rows_dup)，IO 错误 $(stat_field io_errors)，RSS $(echo "$(rss_kb $SRV) / 1024" | bc) MB"
curl -s "$API/series?key=sim/7&from=-$((IV * 20))&to=-$((IV * 2))&tier=0&fields=value" | python3 -c "
import json, sys
j = json.load(sys.stdin); t = j['t']
gaps = [b - a for a, b in zip(t, t[1:]) if b - a != $IV]
print('重启前后 sim/7 原始层 %d 个点，缺口 %d 处' % (len(t), len(gaps)))"

kill $PUSH; kill -TERM $SRV; wait $SRV 2>/dev/null
trap - EXIT
echo "完成"
