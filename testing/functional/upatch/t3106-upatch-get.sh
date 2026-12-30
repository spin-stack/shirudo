#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3106 -- `shirudo upatch get <name>` dumps the BPF line info (source)
# of a LOADED upatch read from the kernel (the BTF the signed gen_loader
# installed). Loads the marker fentry upatch, asserts `get` shows the
# marker source, in text and in its JSON form with the payload the
# artifact names and the runs the kernel skipped of its one program, and
# that `upatch load --get` wrote the same document, then unloads + cleans
# up on EXIT.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
NAME=shirudo-test-marker
LOAD="$FIXTURES/$NAME.upatch"
UNLOAD="$FIXTURES/$NAME.unload.upatch"
PIN="/run/shirudo/bpffs/upatches/$NAME/link"
WORK=$(mktemp -d)

restore() {
	if [ -e "$PIN" ]; then
		"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null 2>&1 || true
	fi
	rm -f "/var/lib/shirudo/upatches/$NAME.upatch"
	rm -rf "$WORK"
}
trap restore EXIT

[ -s "$LOAD" ] || test_skip_all "missing marker fixture"
[ -s "$UNLOAD" ] || test_skip_all "missing marker unload fixture"

test_expect_success 'a --get path it cannot write refuses the load before it loads' '
	! "$SHIRUDO_BIN" upatch load --get "$WORK/missing/get.json" "$LOAD" \
		2>"$WORK/early.err" &&
	grep -q "for --get: .*; nothing loaded" "$WORK/early.err" &&
	[ ! -e "$PIN" ]
'

# A file there already, at 0644: the load makes it private before it writes.
install -m 644 /dev/null "$WORK/loaded.json"
"$SHIRUDO_BIN" upatch load --get "$WORK/loaded.json" "$LOAD" >/dev/null 2>&1 ||
	test_skip_all "load failed"

test_expect_success 'upatch get --source dumps the loaded source line from the kernel' '
	"$SHIRUDO_BIN" upatch get "$NAME" --source 2>/dev/null |
		grep -q "shirudo_test_marker" &&
	! "$SHIRUDO_BIN" upatch get "$NAME" 2>/dev/null |
		grep -q "shirudo_test_marker"
'

test_expect_success 'its JSON form names the program, payload and source' '
	"$SHIRUDO_BIN" upatch get "$NAME" >"$WORK/get.txt" &&
	"$SHIRUDO_BIN" upatch get "$NAME" --json >"$WORK/get.json" &&
	"$SHIRUDO_BIN" upatch info --json "$LOAD" >"$WORK/info.json" &&
	python3 - "$WORK/get.json" "$WORK/info.json" "$WORK/get.txt" <<'\''PY'\''
import json, re, sys
doc = json.load(open(sys.argv[1]))
payload = json.load(open(sys.argv[2]))["payload_sha256"]
text = open(sys.argv[3]).read()
assert set(doc) == {"schema", "upatch"} and doc["schema"] == 1, doc
u = doc["upatch"]
assert set(u) == {"name", "location", "program_id", "loaded_at", "age_sec",
                  "payload_sha256", "config_base", "config_map",
                  "config_key", "missed_runs", "programs", "source",
                  "maps"}, u
assert u["config_base"] is None and u["config_key"] is None, u
assert u["name"] == "shirudo-test-marker"
assert u["location"] == "fentry/do_nanosleep"
assert u["program_id"] > 0
assert re.search(r"^Program ID: +%d$" % u["program_id"], text, re.M)
assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", u["loaded_at"])
assert isinstance(u["age_sec"], int) and u["age_sec"] >= 0, u
assert u["payload_sha256"] == payload
assert isinstance(u["missed_runs"], int) and u["missed_runs"] >= 0, u
assert u["programs"] == [{"location": "fentry/do_nanosleep",
                          "program_id": u["program_id"],
                          "missed_runs": u["missed_runs"]}], u
assert re.search(r"^Missed runs: +%d$" % u["missed_runs"], text, re.M)
assert re.search(r"^  fentry/do_nanosleep +%d +%d$" %
                 (u["program_id"], u["missed_runs"]), text, re.M), text
lines = [(f["path"], line["line"], line["src"])
         for f in u["source"]["files"] for line in f["lines"]]
assert any(path.endswith("/marker.bpf.c") and n > 0 and
           "shirudo_test_marker" in src for path, n, src in lines), lines
assert u["maps"] == []
PY
'

test_expect_success 'upatch load --get made a 0644 file for root alone' '
	[ "$(stat -c %a "$WORK/loaded.json")" = 600 ]
'

test_expect_success 'upatch load --get wrote what get --json --show-full prints' '
	"$SHIRUDO_BIN" upatch get "$NAME" --json --show-full >"$WORK/full.json" &&
	python3 - "$WORK/loaded.json" "$WORK/full.json" <<'\''PY'\''
import json, sys
def steady(path):
    u = json.load(open(path))["upatch"]
    # The age and the skipped runs move between the two reads.
    for key in ("age_sec", "missed_runs"):
        u.pop(key)
    for p in u["programs"]:
        p.pop("missed_runs")
    return u
loaded, got = steady(sys.argv[1]), steady(sys.argv[2])
assert loaded == got, (loaded, got)
assert loaded["name"] == "shirudo-test-marker", loaded
PY
'

test_expect_success 'a name that is not loaded has no JSON form' '
	! "$SHIRUDO_BIN" upatch get shirudo-test-not-loaded --json \
		>"$WORK/missing.json" 2>/dev/null &&
	[ ! -s "$WORK/missing.json" ]
'

test_done
