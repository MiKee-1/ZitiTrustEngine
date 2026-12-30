#!/bin/bash
# Shared code for the scenario runs, sourced by each scenario's run.sh.
#
# One directory per scenario under scenarios/, holding its run.sh and the
# files it copies into the lab. SCENARIO_DIR is that directory, relative
# to the repo root (the working directory once this file is sourced).
#
# A run has three timed phases: normal-before, attack, normal-after. The
# scenario script defines attack_start and attack_stop and calls
# run_scenario, which:
#   - checks that the lab is up (it never starts or stops the stack) and
#     that the polling loop and osqueryd, started by each gateway's
#     entrypoint, are running, and waits for each gateway's last poll to be
#     a successful post;
#   - checks that the TrustEngine is running in active mode and trusts both
#     gateways: a level left by an earlier attack would spoil the run;
#   - exports the identity names before the first phase and the posture
#     data after the last one (analysis/), outside the phases: both log in
#     as admin on the controller;
#   - writes the ground truth of the run to logs/runs/<run id>.jsonl, one
#     JSON line per event (phase boundaries, attack actions) with its UTC
#     time taken from the lab's own clock, inside a container, so that it
#     lines up with the log sources;
#   - saves the TrustEngine's state (decisions, facts, actions) and its output
#     to logs/runs/<run id>.sqlite and .trustengine.log: the state is on a
#     volume, which `down -v` deletes.
#
# A scenario that also defines final_attack gets a fourth phase, "final", after
# normal-after.
#
# The ground truth is the label the TrustEngine will be checked against,
# not one of its sources.
#
# Durations in seconds, from the environment: NORMAL_BEFORE, ATTACK and
# NORMAL_AFTER (default 300, 600, 300). Ctrl+C during a run calls
# attack_stop if the attack is in progress and records the run as aborted.
#
# After a run: stop the lab and archive logs/, so that each run has its own
# set of logs.

set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash: pass /paths to docker untouched
SCENARIO_DIR="scenarios/$(basename "$(cd "$(dirname "$0")" && pwd)")"
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

NORMAL_BEFORE="${NORMAL_BEFORE:-300}"
ATTACK="${ATTACK:-600}"
NORMAL_AFTER="${NORMAL_AFTER:-300}"

GATEWAYS="gateway-a gateway-b"
SERVICES="ziti-controller ziti-router ziti-host historian plc zeek trustengine $GATEWAYS"
POLLER_PID=/run/poller.pid
OSQUERY_PID=/var/osquery/osqueryd.pidfile
RUNS_DIR=logs/runs
IN_ATTACK=0

DATE_MS="date -u +%Y-%m-%dT%H:%M:%S.%3NZ"

# Shell commands to run in a gateway (with lab_do, to take the time in the
# same exec). STOP_POLLER stops the polling loop and waits for its pid file
# to go. START_POLLER starts it in the background of a shell that exits
# right away, so that PID 1 adopts it, as when the entrypoint starts it:
# osquery reports the same parent either way. Its output goes to its own
# log file only.
STOP_POLLER="kill \$(cat $POLLER_PID) 2>/dev/null; \
for i in \$(seq 50); do [ -e $POLLER_PID ] || break; sleep 0.1; done"
START_POLLER="gateway-poller poller.py < /dev/null > /dev/null 2>&1 &"

# UTC time from the lab's clock, in milliseconds
lab_now() {
  docker compose exec -T plc $DATE_MS | tr -d '\r'
}

# lab_do <service> <command>: runs the command in that container and prints
# the lab time taken right before it, in the same exec. For the actions
# whose time matters: an event recorded afterwards would be late by the
# duration of a docker exec (~0.5 s).
lab_do() {
  docker compose exec -T "$1" sh -c "$DATE_MS; $2" | tr -d '\r' | head -n 1
}

# event <name> [key=value ...]: appends one line to the ground truth file,
# timed now
event() {
  event_at "$(lab_now)" "$@"
}

# event_at <time> <name> [key=value ...]: same, with a time taken earlier
event_at() {
  local line kv v
  line="{\"t\":\"$1\",\"run\":\"$RUN_ID\",\"event\":\"$2\""
  shift 2
  for kv in "$@"; do
    v=${kv#*=}; v=${v//\\/\\\\}; v=${v//\"/\\\"}
    line+=",\"${kv%%=*}\":\"$v\""
  done
  line+="}"
  echo "$line" >> "$RUN_FILE"
  echo "  $line"
}

# running <gateway> <pid file>: true if that process is alive in the gateway
running() {
  docker compose exec -T "$1" sh -c "kill -0 \$(cat $2 2>/dev/null) 2>/dev/null"
}

# holding registers 0-9 of the plc, comma separated, read from inside the
# plc container over 127.0.0.1: Zeek listens on eth0 only, so this read
# does not show up in the log sources
plc_registers() {
  docker compose exec -T plc python -c '
from pymodbus.client import ModbusTcpClient
c = ModbusTcpClient("127.0.0.1", port=502)
c.connect()
r = c.read_holding_registers(0, count=10, device_id=0)
c.close()
print(",".join(map(str, r.registers)))' | tr -d '\r'
}

# waits until the last line of the gateway's poller log is a successful post
wait_post_ok() {
  local f="logs/poller/$1/poller-$1.log" i
  for i in $(seq 30); do
    tail -n 1 "$f" 2>/dev/null | grep -q ' post=201 ' && return 0
    sleep 2
  done
  echo "$1: no successful post in 60 s, see $f" >&2
  exit 1
}

# exits unless the TrustEngine is cycling, in active mode, with every gateway
# trusted
check_trustengine() {
  docker compose exec -T trustengine python - $GATEWAYS <<'PY' || exit 1
import sqlite3, sys, time
db = sqlite3.connect("file:/state/trustengine.sqlite?mode=ro", uri=True)
[mode] = db.execute("SELECT mode FROM mode").fetchone()
[last] = db.execute("SELECT MAX(cycle) FROM checkpoint").fetchone()
if mode != "active":
    sys.exit(f"the TrustEngine is in {mode} mode, not active: see .env")
if last is None or time.time() - last > 30:
    sys.exit("the TrustEngine has not finished a cycle in the last 30 s")
for gateway, level in db.execute("SELECT identity, level FROM levels"):
    if gateway in sys.argv[1:] and level != 0:
        sys.exit(f"{gateway} is not trusted (level {level}): start again from `docker compose down -v`")
PY
}

# copies the TrustEngine's state and output next to the ground truth. A
# failure is reported but does not stop the run: its logs are still good.
save_trustengine() {
  local out="$RUNS_DIR/$RUN_ID"
  # SQLite's own backup: a consistent copy even in the middle of a cycle
  if docker compose exec -T trustengine python -c '
import sqlite3, sys
copy = sqlite3.connect(":memory:")
sqlite3.connect("file:/state/trustengine.sqlite?mode=ro", uri=True).backup(copy)
sys.stdout.buffer.write(copy.serialize())' > "$out.sqlite"; then
    event trustengine-state-saved file="$RUN_ID.sqlite"
  else
    rm -f "$out.sqlite"
    echo "the TrustEngine's state was not saved" >&2
  fi
  docker compose logs --no-log-prefix trustengine > "$out.trustengine.log" 2>&1 || true
}

preflight() {
  local up s g
  up=$(docker compose ps --status running --services | tr -d '\r')
  for s in $SERVICES; do
    grep -qx "$s" <<<"$up" || { echo "$s is not running: start the lab first" >&2; exit 1; }
  done
  # started by the gateway's entrypoint: if one is missing something in the
  # gateway is wrong, and the run would not show the normal behaviour
  for g in $GATEWAYS; do
    running "$g" "$OSQUERY_PID" || { echo "$g: osqueryd is not running, see logs/osquery/$g/" >&2; exit 1; }
    running "$g" "$POLLER_PID" || { echo "$g: polling loop is not running, see its log in logs/poller/$g/" >&2; exit 1; }
  done
  for g in $GATEWAYS; do wait_post_ok "$g"; done
  check_trustengine
}

# phase_wait <seconds>: sleeps, telling when the wait ends
phase_wait() {
  echo "  waiting $1 s, until ~$(date -u -d "+$1 seconds" +%H:%M:%S) UTC"
  sleep "$1"
}

on_abort() {
  trap - INT TERM
  echo "interrupted"
  if [ "$IN_ATTACK" = 1 ]; then
    attack_stop || true
  fi
  save_trustengine
  event run-aborted
  exit 130
}

# run_scenario <scenario> <target gateway or "none"> <description> [key=value ...]
# Extra key=value pairs are the scenario's parameters, recorded in run-start.
run_scenario() {
  local scenario=$1 target=$2 description=$3
  shift 3
  preflight
  mkdir -p "$RUNS_DIR"
  RUN_ID="$(lab_now | tr -d ':-' | cut -c1-15)Z-$scenario"
  RUN_FILE="$RUNS_DIR/$RUN_ID.jsonl"
  echo "run $RUN_ID, ground truth in $RUN_FILE"

  # the code version that produced this run's logs; dirty=yes if the
  # working tree had uncommitted changes
  local commit dirty=no
  commit=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
  [ -z "$(git status --porcelain 2>/dev/null)" ] || dirty=yes

  event run-start scenario="$scenario" target="$target" description="$description" \
    commit="$commit" dirty="$dirty" \
    normal_before_s="$NORMAL_BEFORE" attack_s="$ATTACK" normal_after_s="$NORMAL_AFTER" "$@"
  analysis/export_identities.sh
  event identities-exported
  trap on_abort INT TERM

  event phase-start phase=normal-before
  phase_wait "$NORMAL_BEFORE"
  event phase-end phase=normal-before

  event phase-start phase=attack
  IN_ATTACK=1
  attack_start
  phase_wait "$ATTACK"
  attack_stop
  IN_ATTACK=0
  event phase-end phase=attack

  event phase-start phase=normal-after
  phase_wait "$NORMAL_AFTER"
  event phase-end phase=normal-after

  if declare -F final_attack > /dev/null; then
    event phase-start phase=final
    IN_ATTACK=1
    final_attack
    attack_stop
    IN_ATTACK=0
    event phase-end phase=final
  fi

  trap - INT TERM
  analysis/posture_status.sh
  event posture-exported
  save_trustengine
  event run-end
  echo "done: stop the lab and archive logs/ before the next run"
}
