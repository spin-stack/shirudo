#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t8107 -- the maps of a confidential upatch on a target. Without a
# records key in the config image every command that shows them refuses;
# with one they leave in envelopes alone, as text, JSON lines and OTLP
# logs, which open with the private key and fold to what the TPM holds.
# The fixture is that of t8103, built with --confidential: a serializer
# that hands its two counters, 10 packets and 150 bytes, to one reader.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
NAME=shirudo-test-sealed-counters
PLAIN=shirudo-test-serialized-metric
PIN="/run/shirudo/bpffs/upatches/$NAME"
R=$(pwd)/helper/test-records
SEED=$(printf '%064d' 7)
WORK=$(mktemp -d)
SERVER=""
TIMER_WAS_ACTIVE=0
for n in $NAME $PLAIN; do
	[ -s "$FIXTURES/$n.upatch" ] && [ -s "$FIXTURES/$n.unload.upatch" ] ||
		test_skip_all "missing fixture $n"
done
[ -x "$R" ] || test_skip_all "test-records not in the bundle"
! systemctl is-active --quiet shirudo-map-export.timer || TIMER_WAS_ACTIVE=1
systemctl stop shirudo-map-export.timer shirudo-map-export.service \
	>/dev/null 2>&1

unload() {
	[ ! -e "/run/shirudo/bpffs/upatches/$1" ] ||
		"$SHIRUDO_BIN" upatch unload "$FIXTURES/$1.unload.upatch" \
			>/dev/null 2>&1
}

restore() {
	[ -z "$SERVER" ] || kill "$SERVER" 2>/dev/null
	unload $NAME
	unload $PLAIN
	[ $TIMER_WAS_ACTIVE -eq 0 ] ||
		systemctl start shirudo-map-export.timer >/dev/null 2>&1
	rm -rf "$WORK"
}
trap restore EXIT HUP INT TERM

config() {
	"$SHIRUDO_BIN" image update "$SHIRUDO_TEST_KEY_FIXTURES/$1" >/dev/null
}

# What the fixture recorded, as its decoder and an undecoded view name it.
clear_text() {
	grep -q "serialized\|packets\|asInt\|data_hex\|n_entries" "$@"
}

# refuses <command>...: exit 1, nothing shown, and the reason.
refuses() {
	rm -f "$WORK/file"
	"$SHIRUDO_BIN" "$@" >"$WORK/out" 2>"$WORK/err"
	[ $? -eq 1 ] && [ ! -s "$WORK/out" ] && [ ! -s "$WORK/file" ] &&
		grep -q "is confidential, and the config image has no" "$WORK/err" ||
		{
			echo "not refused: $*" >&2
			cat "$WORK/out" "$WORK/err" >&2
			return 1
		}
}

# opens <file with the line> <upatch> <map>: the envelope of the line, in
# $WORK/env, opened: its number, a blank and the records.
opens() {
	python3 - "$1" "$2" "$3" "$WORK/env" <<-\EOF || return 1
	import base64, json, sys
	path, upatch, name, out = sys.argv[1:]
	line, = open(path).read().splitlines()
	doc = json.loads(line)
	assert list(doc) == ["schema", "upatch", "map", "envelope"], doc
	assert (doc["schema"], doc["upatch"], doc["map"]) == (1, upatch, name)
	open(out, "wb").write(base64.b64decode(doc["envelope"], validate=True))
	EOF
	"$R" open "$SEED" "$WORK/env"
}

# counted <file with the line> <seq> <packets> <bytes>
counted() {
	opens "$1" $NAME counters >"$WORK/plain" &&
	python3 - "$WORK/plain" "$NAME" "$2" "$3" "$4" <<-\EOF
	import json, sys
	path, upatch, seq, packets, octets = sys.argv[1:]
	number, plain = open(path).read().split(" ", 1)
	doc = json.loads(plain)
	assert number == seq, number
	assert list(doc) == ["schema", "upatch", "map", "records"], doc
	assert (doc["upatch"], doc["map"]) == (upatch, "counters"), doc
	got = [m["sum"]["dataPoints"][0]["asInt"] for m in doc["records"]]
	assert got == [packets, octets], got
	EOF
}

# The envelopes kept so far, against what the index holds.
chain() {
	python3 helper/records_check.py "$("$R" value)" "$WORK"/kept/*.env |
		tr '\n' ' ' | sed 's/ $//'
}

keep() {
	mkdir -p "$WORK/kept" && cp "$WORK/env" "$WORK/kept/$1.env"
}

config config-otel || test_skip_all "the config image did not activate"

test_expect_success 'a target that showed no confidential map has no records index' '
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$PLAIN.upatch" >/dev/null 2>&1 &&
	"$SHIRUDO_BIN" upatch map $PLAIN counters --json="$WORK/plain.ndjson" &&
	clear_text "$WORK/plain.ndjson" &&
	[ "$("$R" value)" = undefined ] &&
	! ls /var/lib/shirudo/records 2>/dev/null
'

test_expect_success 'without a records key a load with --get is refused before the load' '
	refuses upatch load "$FIXTURES/$NAME.upatch" --get "$WORK/file" &&
	refuses upatch load "$FIXTURES/$NAME.upatch" --get - &&
	[ ! -e "$PIN" ]
'

test_expect_success 'without a records key every command that shows its maps refuses' '
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$NAME.upatch" >/dev/null 2>&1 &&
	refuses upatch map $NAME counters &&
	refuses upatch map $NAME counters --json &&
	refuses upatch map $NAME counters --raw &&
	refuses upatch map $NAME counters --raw --json &&
	refuses upatch map $NAME counters --show-full &&
	refuses upatch map $NAME counter_state &&
	refuses upatch map $NAME counters --json="$WORK/file" &&
	refuses upatch map $NAME counters --json="$WORK/file" --peek &&
	refuses upatch map $NAME counters --otel &&
	refuses upatch map $NAME counters --otel --peek &&
	refuses upatch get $NAME &&
	refuses upatch get $NAME --show-full --source &&
	refuses upatch get $NAME --json &&
	[ "$("$R" value)" = undefined ]
'

test_expect_success 'without a records key an export of all takes the other upatches' '
	! "$SHIRUDO_BIN" upatch map --all --json="$WORK/all.ndjson" \
		2>"$WORK/err" &&
	grep -q "$NAME is confidential" "$WORK/err" &&
	python3 - "$WORK/all.ndjson" $NAME <<-\EOF
	import json, sys
	lines = [json.loads(line) for line in open(sys.argv[1])]
	assert lines and not any(sys.argv[2] in json.dumps(l) for l in lines), lines
	EOF
'

config config-records

test_expect_success 'a map shown is an envelope outside the chain' '
	for args in "" --json --show-full --raw; do
		"$SHIRUDO_BIN" upatch map $NAME counters $args >"$WORK/out" &&
		! clear_text "$WORK/out" &&
		opens "$WORK/out" $NAME counters >"$WORK/plain" &&
		grep -q "^0 " "$WORK/plain" || return 1
	done &&
	"$SHIRUDO_BIN" upatch map $NAME counters >"$WORK/out" &&
	counted "$WORK/out" 0 10 150 &&
	[ "$("$R" value)" = undefined ]
'

test_expect_success 'what the upatch holds is listed, and its maps are sealed in get' '
	"$SHIRUDO_BIN" upatch map $NAME | grep -q " $NAME  *counters " &&
	"$SHIRUDO_BIN" upatch get $NAME >"$WORK/get.txt" &&
	grep -q "^  counters .* sealed$" "$WORK/get.txt" &&
	"$SHIRUDO_BIN" upatch get $NAME --json >"$WORK/get.json" &&
	! grep -q "asInt\|data_hex\|n_entries" "$WORK/get.json" &&
	python3 - "$WORK/get.json" "$WORK/env" <<-\EOF &&
	import base64, json, sys
	maps = {m["name"]: m for m in json.load(open(sys.argv[1]))["upatch"]["maps"]}
	assert all(set(m) == {"name", "type", "max_entries", "envelope"}
	           for m in maps.values()), maps
	open(sys.argv[2], "wb").write(base64.b64decode(maps["counters"]["envelope"]))
	EOF
	"$R" open "$SEED" "$WORK/env" | grep -q "^0 .*data_hex"
'

test_expect_success 'an export is an interval, and drains the map into its envelope' '
	"$SHIRUDO_BIN" upatch map $NAME counters --json="$WORK/1.ndjson" &&
	! clear_text "$WORK/1.ndjson" &&
	counted "$WORK/1.ndjson" 1 10 150 && keep 1 &&
	"$SHIRUDO_BIN" upatch map $NAME counters --json="$WORK/2.ndjson" &&
	counted "$WORK/2.ndjson" 2 0 0 && keep 2 &&
	[ "$(chain)" = "holds 2" ]
'

sink() {
	rm -f "$WORK/port"
	SHIRUDO_TEST_OTEL_PORT=5444 python3 helper/otel-mock.py success \
		"$WORK/port" "$WORK/body" "$WORK/meta" &
	SERVER=$!
	i=0
	while [ ! -s "$WORK/port" ] && [ $i -lt 100 ]; do
		i=$((i + 1))
		sleep .05
	done
}

# Its decoder makes metrics of the map: they stay in the envelope.
test_expect_success 'an OTLP export is one log record that holds the envelope' '
	sink &&
	"$SHIRUDO_BIN" upatch map $NAME counters --otel &&
	wait $SERVER && SERVER= &&
	! clear_text "$WORK/body" &&
	python3 - "$WORK/body" "$WORK/meta" "$WORK/3.ndjson" $NAME <<-\EOF &&
	import json, sys
	body, meta = (json.load(open(p)) for p in sys.argv[1:3])
	assert meta["path"].endswith("/v1/logs"), meta
	record, = body["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
	assert record["eventName"] == "shirudo.bpf.map.sealed", record
	assert record["attributes"] == [{"key": "shirudo.upatch.name",
	                                 "value": {"stringValue": sys.argv[4]}}]
	open(sys.argv[3], "w").write(record["body"]["stringValue"])
	EOF
	counted "$WORK/3.ndjson" 3 0 0 && keep 3 &&
	[ "$(chain)" = "holds 3" ]
'

test_expect_success 'an export nobody took names its interval as lost' '
	! "$SHIRUDO_BIN" upatch map $NAME counters --otel 2>"$WORK/err" &&
	grep -q "interval 4, of $NAME/counters, stays open" "$WORK/err" &&
	[ "$(chain)" = "lost 4 holds 3" ] &&
	"$SHIRUDO_BIN" upatch map $NAME counters --json="$WORK/5.ndjson" &&
	counted "$WORK/5.ndjson" 5 0 0 && keep 5 &&
	[ "$(chain)" = "lost 4 holds 5" ]
'

test_expect_success 'a map that is not there opens no interval' '
	! "$SHIRUDO_BIN" upatch map $NAME missing --json="$WORK/file" 2>"$WORK/err" &&
	grep -q "has no map missing" "$WORK/err" &&
	[ "$(chain)" = "lost 4 holds 5" ]
'

test_expect_success 'an export of all seals the maps of the confidential upatch alone' '
	"$SHIRUDO_BIN" upatch map --all --json="$WORK/all.ndjson" >/dev/null 2>&1
	grep -c "\"envelope\":" "$WORK/all.ndjson" >"$WORK/sealed" &&
	[ "$(cat "$WORK/sealed")" -eq \
	  "$("$SHIRUDO_BIN" upatch map $NAME --json | grep -o "\"name\":" | wc -l)" ] &&
	grep -q "shirudo.serialized.packets" "$WORK/all.ndjson" &&
	! grep "$NAME" "$WORK/all.ndjson" | grep -qv "\"envelope\":"
'

test_expect_success 'load --get writes sealed maps' '
	unload $NAME &&
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$NAME.upatch" \
		--get "$WORK/get.json" >/dev/null 2>&1 &&
	grep -q "\"envelope\":" "$WORK/get.json" &&
	! grep -q "asInt\|data_hex\|n_entries" "$WORK/get.json"
'

test_expect_success 'root cannot take the mark off the pins' '
	python3 - "$PIN" <<-\EOF &&
	import os, sys
	name = "security.bpf.shirudo.confidential"
	for change in (lambda: os.removexattr(sys.argv[1], name),
	               lambda: os.setxattr(sys.argv[1], name, b"")):
	    try:
	        change()
	    except PermissionError:
	        continue
	    raise SystemExit("the mark was changed")
	EOF
	"$SHIRUDO_BIN" upatch map $NAME counters >"$WORK/out" &&
	! clear_text "$WORK/out"
'

test_expect_success 'a upatch that is not confidential reads as before' '
	unload $PLAIN &&
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$PLAIN.upatch" >/dev/null 2>&1 &&
	before=$("$R" value) &&
	"$SHIRUDO_BIN" upatch map $PLAIN counters --json="$WORK/again.ndjson" &&
	cmp "$WORK/plain.ndjson" "$WORK/again.ndjson" &&
	[ "$("$R" value)" = "$before" ]
'

test_done
