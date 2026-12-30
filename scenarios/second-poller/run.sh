#!/bin/bash
# A gateway's identity used twice from the same IP: combined evidence.
#
# In scenario 1 the clone gives itself away with a second IP. Here there is
# none: a second polling loop runs on the gateway itself, next to the real one,
# with its own Modbus connection to the plc, and posts to the historian through
# the gateway's tunneler. It only reads, and every send follows a read, so there
# is no hard evidence. What is left are two soft signals, both seen from
# outside the gateway: twice the reads and circuits expected, and a second Modbus
# connection in use together with the first.
#
# It stands in for any clone behind the gateway's IP (same machine, NAT). A
# clone with a tunneler of its own would also log in a second time, from the
# same IP: no rule of the TrustEngine looks at that, so the decision is the same.
#
# With SECOND_INTERVAL above about 20 s the extra reads stay under the
# threshold of the rhythm, and one signal alone never takes the access away.
#
# The output of the second loop is logs/runs/<run id>.second-poller.log.
#
#   scenarios/second-poller/run.sh        # TARGET=gateway-b for the other one
source "$(dirname "$0")/../common/lib.sh"

TARGET="${TARGET:-gateway-a}"
SECOND_INTERVAL="${SECOND_INTERVAL:-10}"
SECOND_PID=/tmp/second-poller.pid

attack_start() {
  local t
  docker compose cp "$SCENARIO_DIR/second_poller.py" "$TARGET":/tmp/second_poller.py
  t=$(lab_now)
  docker compose exec -T -e POLL_INTERVAL="$SECOND_INTERVAL" -e POLLER_LOG_DIR=/tmp/second-poller \
    "$TARGET" python /tmp/second_poller.py \
    < /dev/null > "$RUNS_DIR/$RUN_ID.second-poller.log" 2>&1 &
  SECOND_JOB=$!
  event_at "$t" action what="second polling loop started" gateway="$TARGET" \
    interval_s="$SECOND_INTERVAL" log="$RUN_ID.second-poller.log"
}

# also called on Ctrl+C
attack_stop() {
  local t
  t=$(lab_do "$TARGET" "kill \$(cat $SECOND_PID) 2>/dev/null")
  wait "${SECOND_JOB:-}" 2>/dev/null || true
  docker compose exec -T "$TARGET" rm -rf /tmp/second_poller.py /tmp/second-poller || true
  event_at "$t" action what="second polling loop stopped" gateway="$TARGET"
}

run_scenario second-poller "$TARGET" \
  "a second polling loop on the gateway: same identity, same IP, twice the rhythm" \
  second_interval_s="$SECOND_INTERVAL"
