#!/bin/bash
# 长范围查询测试（设计 §5.4、§12.2）：灌出满保留期的数据，量各层整段查询在页缓存冷、热两种情况下的耗时。
#
# 用法：tests/longrange.sh [数据目录前缀] [对象数] [字段数]      （先 cargo build --release --bins --examples）
# 默认：/tmp/kestrel-lr 1000 16。要 root（清页缓存）。两个场景合计写入约 20 GB，跑完自己删掉。
#   场景 A：30 秒间隔、7 天  → 1 分钟层查 1 天（约 45 个窗口）、5 分钟层查 7 天（约 63 个）
#   场景 B：300 秒间隔、90 天 → 1 小时层查 90 天（约 68 个窗口）
set -u
cd "$(dirname "$0")/.."
PREFIX=${1:-/tmp/kestrel-lr}
N=${2:-1000}
F=${3:-16}
BIN=target/release/examples/longrange
[ -x $BIN ] || { echo "先 cargo build --release --bins --examples"; exit 2; }

run() {
    local dir=$1 interval=$2 days=$3
    echo "== 场景：$N 个对象 × $F 字段，间隔 ${interval}s，$days 天，目录 $dir"
    $BIN build "$dir" "$N" "$F" "$interval" "$days" || exit 1
    echo "占用：$(du -sh "$dir/seg" | cut -f1)；各层：$(du -sh "$dir"/seg/* | awk '{printf "%s=%s ", $2, $1}' | sed "s#$dir/seg/##g")"
    echo "-- 冷（刚清过页缓存）"
    sync; echo 3 > /proc/sys/vm/drop_caches
    $BIN query "$dir" 30
    echo "-- 热（紧接着再查一遍同样的对象）"
    $BIN query "$dir" 30
    rm -rf "$dir"
    echo
}

run "$PREFIX-a" 30 7
run "$PREFIX-b" 300 90
echo "完成"
