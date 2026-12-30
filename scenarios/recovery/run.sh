#!/bin/bash
# What comes after an attack: are restored gateways stable?
#
#   normal-before  nothing (2 h): false positives on gateways never attacked
#   attack         gateway-a writes to the plc once: quarantine. The attack over,
#                  it is restored: back to suspect, then trusted by itself.
#                  gateway-b keeps writing: quarantine, then blocked. Restored,
#                  it gets a new identity and enrolls again
#   normal-after   nothing (5.5 h): are they stable, or does something old
#                  bring them down again?
#   final          one write from each gateway: hours later, and with a new
#                  identity, they must still be caught
#
# The restores are asked through the admin interface, as the administrator would
# from the browser, RESTORE_AFTER seconds after the attack ended: at least 75, so
# that its last traces are out of the detector's 60 s windows.
#
# The writes are those of the write-separate-process scenario. This is the only
# scenario that restarts a gateway: gateway-b, to enroll.
#
#   scenarios/recovery/run.sh
ATTACK="${ATTACK:-10}"   # only what is waited after the last restore
NORMAL_BEFORE="${NORMAL_BEFORE:-7200}"
NORMAL_AFTER="${NORMAL_AFTER:-19800}"
RESTORE_AFTER="${RESTORE_AFTER:-300}"
source "$(dirname "$0")/../common/lib.sh"

QUARANTINE=2
BLOCKED=3
WRITER=scenarios/write-separate-process/modbus_writer.py

setting() { grep "^$1=" .env | cut -d= -f2; }
ADMIN="http://$(setting TRUSTENGINE_IT_IP):$(setting TRUSTENGINE_ADMIN_PORT)"
ADMIN_LOGIN="$(setting TRUSTENGINE_ADMIN_USER):$(setting TRUSTENGINE_ADMIN_PWD)"

fail() {
  echo "$1" >&2
  save_trustengine
  event run-aborted reason="$1"
  exit 1
}

# write_start <gateway> <seconds> <interval>
write_start() {
  local t
  docker compose cp "$WRITER" "$1":/tmp/modbus_writer.py
  t=$(lab_now)
  docker compose exec -T "$1" python /tmp/modbus_writer.py "$2" "$3" 1 \
    < /dev/null >> "$RUNS_DIR/$RUN_ID.$1.writes.log" &
  WRITER_JOB=$!
  event_at "$t" attack-start gateway="$1" interval_s="$3"
}

write_stop() {
  docker compose exec -T "$1" sh -c \
    'kill $(cat /tmp/modbus_writer.pid) 2>/dev/null; rm -f /tmp/modbus_writer.py /tmp/modbus_writer.pid' || true
  wait "${WRITER_JOB:-}" 2>/dev/null || true
  event attack-stop gateway="$1"
}

# wait_level <gateway> <level>: up to 4 minutes
wait_level() {
  local i level
  for i in $(seq 48); do
    level=$(docker compose exec -T trustengine python - "$1" <<'PY' | tr -d '\r'
import sqlite3, sys
db = sqlite3.connect("file:/state/trustengine.sqlite?mode=ro", uri=True)
print((db.execute("SELECT level FROM levels WHERE identity = ?", sys.argv[1:]).fetchone() or [0])[0])
PY
)
    if [ "$level" = "$2" ]; then return 0; fi
    sleep 5
  done
  fail "$1 did not reach level $2"
}

# restore <gateway> <level it is at>: the form of the admin page
restore() {
  local t code
  t=$(lab_now)
  code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' -u "$ADMIN_LOGIN" \
    -d "gateway=$1" -d "level=$2" -d "note=attack over, gateway checked" "$ADMIN/restore") || true
  [ "$code" = 303 ] || fail "restore of $1 refused by the admin interface: HTTP $code"
  event_at "$t" restore-asked gateway="$1"
}

# enroll <gateway>: takes the one-time token from the admin page to the gateway
# (never on the host's disk) and restarts it
enroll() {
  local i
  for i in $(seq 24); do
    if curl -sf -m 10 -u "$ADMIN_LOGIN" "$ADMIN/token?gateway=$1" \
        | docker compose exec -T "$1" sh -c "cat > /tmp/token && test -s /tmp/token &&
            mv /tmp/token /identities/$1.jwt && rm -f /identities/$1.json"; then
      docker compose restart "$1"
      event enrolled gateway="$1"
      return 0
    fi
    sleep 5
  done
  fail "no enrollment token for $1"
}

attack_start() {
  write_start gateway-a 5 30          # one write
  wait_level gateway-a "$QUARANTINE"
  write_stop gateway-a
  sleep "$RESTORE_AFTER"
  restore gateway-a "$QUARANTINE"
  sleep 20
  wait_post_ok gateway-a

  write_start gateway-b 600 20
  wait_level gateway-b "$BLOCKED"
  write_stop gateway-b
  sleep "$RESTORE_AFTER"
  restore gateway-b "$BLOCKED"
  enroll gateway-b
  sleep 20
  wait_post_ok gateway-b
}

final_attack() {
  local g
  for g in $GATEWAYS; do
    write_start "$g" 5 30
    wait_level "$g" "$QUARANTINE"
    write_stop "$g"
  done
  sleep 30   # time for a send to be denied
}

# on Ctrl+C, or at the end of a phase, when the writers are already stopped
attack_stop() {
  local g
  for g in $GATEWAYS; do
    docker compose exec -T "$g" sh -c 'kill $(cat /tmp/modbus_writer.pid) 2>/dev/null' || true
  done
}

run_scenario recovery "gateway-a gateway-b" \
  "both gateways attacked, restored by the administrator, then left alone" \
  restore_after_s="$RESTORE_AFTER"
