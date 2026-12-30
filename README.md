# ZitiTrustEngine

An external TrustEngine for OpenZiti in an OT/IT context
(gateways that poll a Modbus server and write to a historian).

Current state: the full lab, and a TrustEngine (`trustengine/`) that runs
in it as a container, reads the sources live, decides trust levels and
applies them on OpenZiti (quarantine, block). Two isolated
networks (`ot`, `it`) bridged only by the Ziti overlay; a synthetic Modbus
server (`plc`); two gateways, each running `ziti-edge-tunnel`, a polling
loop and `osqueryd`; a historian reachable only as a Ziti service, guarded
by a process posture check; and the log sources (Ziti controller events
and process log, Zeek on the Modbus traffic, osquery on the gateways).

## Start

```sh
docker compose up -d --build
analysis/export_identities.sh    # identity names, after every fresh start
```

On first start `ziti-setup` creates each identity and leaves only its
one-time enrollment token; the container that uses the identity enrolls it
(the gateways in `gateway/entrypoint.sh`, `ziti-host` in its image's own
entrypoint), so each private key is generated where it is used.

Each gateway then starts `ziti-edge-tunnel`, `osqueryd` and the polling
loop on its own (`gateway/entrypoint.sh`), like a gateway whose services
start at boot. Until the tunneler is ready the polling loop's first cycles
fail; it carries on by itself.

Before the controller starts, the one-shot `logs-init` service creates the
`logs/` directories the containers write into, if missing, and makes them
writable by everyone (777) on every `up`: a bind-mount source that Docker
creates on its own belongs to root with mode 755, and the controller runs
as uid 2171.

## Versions

The OpenZiti versions are pinned in `.env`: `ZITI_VERSION` (controller,
router, `ziti-setup`) and `ZITI_TUNNEL_VERSION` (`ziti-edge-tunnel` in the
gateways and the `ziti-host` image). With a v2.x controller the tunneler
never delivers the process posture check's result, so every gateway dial
is denied. After changing `ZITI_VERSION`, start from scratch
(`docker compose down -v`): the controller's database and PKI were created
by the previous version.

## Polling loop and osquery

Both start with the gateway. The gateways run Docker's init as PID 1
(`init: true`), which adopts them and reaps them when they end, so a
stopped polling loop does not linger as a zombie in osquery's process
list. To start one again by hand after stopping it, from a shell that
exits right away, so that PID 1 adopts it as when the entrypoint starts it
(osquery reports the parent process):

```sh
docker compose exec -T gateway-a sh -c 'gateway-poller poller.py < /dev/null > /dev/null 2>&1 &'
docker compose exec -T gateway-a sh -c 'bash osqueryd.sh < /dev/null > /dev/null 2>&1 &'
```

- `gateway/poller.py` reads holding register 0 from the `plc` every 10 s
  (reads only) and posts it to `http://historian.ziti:5000`, which the
  tunneler intercepts and carries over the overlay. One line per cycle in
  `logs/poller/<gateway>/`.
- `osqueryd` runs the scheduled queries in `gateway/osquery.conf`
  (processes and sockets on port 502) every 30 s; results in
  `logs/osquery/<gateway>/osqueryd.snapshots.log`.

Both keep a pid file, so a second instance in the same gateway is refused.
Stopping the stack kills the gateways and leaves those files behind, so the
entrypoint removes them on start: a new process could otherwise get the
same pid as the old one and take itself for a second instance.
Each gateway mounts only its own `logs/osquery/<gateway>/` and
`logs/poller/<gateway>/`, so a compromised gateway cannot rewrite the
other one's logs.

## Process posture check

The historian's dial policy requires the posture check `poller-running`:
a gateway may dial the historian only while
`/usr/local/bin/gateway-poller` is running. That executable is a copy of
the Python interpreter used only by the polling loop, since the check
matches the executable path, not the command line. The gateways need
`SYS_PTRACE`: the tunneler switches to the `ziti` group at startup and
could not otherwise see the other processes' executables.

A denied dial does not appear in the controller's event log. To save each
gateway's reported posture and the controller's list of denied dials
(kept only in memory, lost on a controller restart, and limited to the
last 100 denials per identity):

```sh
analysis/posture_status.sh       # writes logs/posture/<UTC time>.json
```

## Checks

```sh
docker compose exec gateway-a python test_dial.py
```

Verifies that the historian on the `it` network is unreachable directly
and reachable only by dialing the Ziti service `historian` (which, with
the posture check, requires the polling loop to be running), then produces
one Modbus read **and one write** and two osquery queries. The write is
exactly what the TrustEngine will flag as anomalous: do not run it during
a recording of normal behaviour.

## Scenario runs

Each scenario is produced on purpose in a short run with known start and
end, so that the logs of every run can be matched against what actually
happened. With the lab up:

```sh
scenarios/control/run.sh                  # no attack: normal behaviour
scenarios/poller-stopped/run.sh           # reference case: polling loop stopped
scenarios/write-tampered-poller/run.sh    # scenario 2: Modbus writes from the tampered poller
scenarios/write-separate-process/run.sh   # scenario 2: Modbus writes from a separate process
scenarios/fake-poller/run.sh              # scenario 3: declared posture in order, osquery tells otherwise
scenarios/cloned-identity/run.sh          # scenario 1: gateway-a's identity used in parallel from another machine
scenarios/second-poller/run.sh            # gateway-a's identity used twice from the same IP: combined evidence
scenarios/recovery/run.sh                 # both gateways attacked, restored, then watched for hours
```

One directory per scenario under `scenarios/`, holding its `run.sh` and
the files it copies into the lab; `scenarios/common/lib.sh` is the shared
code they source.

Every run has three timed phases, `normal-before`, `attack` and
`normal-after` (300, 600 and 300 s by default; set `NORMAL_BEFORE`,
`ATTACK`, `NORMAL_AFTER` to change them). The scripts never start or stop
the stack; they check that the polling loop and osquery are running on
both gateways (started by the entrypoint), wait for a successful post and
check that the TrustEngine is in active mode with both gateways trusted: a run
starts from a `docker compose down -v`. Scenarios that restart the polling loop start it the same way as by
hand above, so that the restarted one has the same parent process.

The ground truth of each run is `logs/runs/<run id>.jsonl`: one JSON line
per event (run start with its parameters and the code commit, phase
boundaries, attack actions), timed by the lab's own clock. It is the label
to check the TrustEngine against, not one of its sources. Commit before a
run: uncommitted changes are recorded as `dirty`. Identity names are exported
before the first phase and the posture data after the last one. The
TrustEngine's state and output are saved as `logs/runs/<run id>.sqlite` and
`.trustengine.log`, since `down -v` deletes the state.

`poller-stopped` copies `probe.py` into the gateway: it dials the
historian every second during the attack phase, so the moment the posture
check starts denying shows up in `logs/runs/<run id>.probe.log` and in the
denied dials of the posture export. The probe itself is an anomaly for the
TrustEngine (too many circuits): `PROBE=no` leaves it out.

The scenario 2 runs write holding register 1 of the `plc` during the
attack phase, in two variants: `write-tampered-poller`, where the gateway's
own polling loop is edited to write on its existing Modbus connection (same
executable and declared posture), and `write-separate-process`, where a
separate tool opens its own connection. Each write is recorded in
`logs/runs/<run id>.writes.log`, and the `plc`'s holding registers are read
(from inside the `plc`, so Zeek does not see it) before and after the
attack. The written values stay in the `plc` until it is restarted.

The scenario 3 run, `fake-poller`, replaces the polling loop with a fake
`gateway-poller` that only sleeps: same executable, so the process posture
check keeps allowing the dial. Meanwhile `attacker.py` posts made-up
readings to the historian at the loop's own times, carrying on from its
last read, without reading the `plc`. The fake process is started before
the real loop is stopped, and the other way round at the end, so the
posture never turns false. Each post is recorded in
`logs/runs/<run id>.posts.log`.

The scenario 1 run, `cloned-identity`, copies gateway-a's enrolled
identity to the `attacker` service, a machine of its own on the `ot`
network (`ATTACKER_OT_IP`) in the Compose profile `attacker`, so `up`
leaves it out. It has the gateways' image but none of their volumes; the
script starts it idle before the run. During the attack phase it runs the
unmodified polling loop as gateway-a, with its own `ziti-edge-tunnel` and
the copied identity, while gateway-a keeps running as usual:
`CLONE_INTERVAL=10` (default) polls at the same rhythm,
`CLONE_INTERVAL=3` at a different one. At the end of the phase the
container is removed, along with its copy of the identity. The clone's
polling loop and tunneler output go to
`logs/runs/<run id>.clone-poller.log` and `.clone-tunnel.log`.

The `second-poller` run starts a second polling loop on the gateway, next to
the real one, with its own Modbus connection and the same tunneler: what a
clone behind the gateway's own IP looks like. No hard evidence, only two soft
signals that last. Its output goes to `logs/runs/<run id>.second-poller.log`.

The `recovery` run is about what comes after an attack. Following a long quiet
period, gateway-a is quarantined and gateway-b blocked by Modbus writes; both are
restored through the admin interface, as the administrator would, and gateway-b
enrolls again. Then hours with nothing going on, and one last write from each
gateway, to check that they are still watched. Its times come from
`python3 -m analysis.recovery_times <run>...`.

After each run, stop the lab and move `logs/` aside before the next one,
so that every run has its own set of logs. The reaction times of one or more
runs, and the false positives:

```sh
python3 -m analysis.run_times <run>... [--csv times.csv]
```

## IP to identity correlation

Zeek only sees IPs; the controller only sees identities. A login
(apiSession event) assigns its IP to that identity until the identity goes
offline (sdk-offline). To annotate every Modbus record with the identity
holding that IP at that time:

```sh
python3 analysis/ip_identity.py
```

Events only carry identity ids. Each export of `export_identities.sh` is
kept in its own file because a `down -v` recreates every identity with a
new id.

## TrustEngine

`trustengine/` (Python standard library only) is being built in steps. So
far it reads the log sources, finds the relevant facts, decides a trust
level per gateway and applies it on OpenZiti, keeping its state in SQLite;
a web page shows it to the administrator, who can restore a gateway.
It runs live, as the `trustengine` container, or on the logs of an
archived run.

- `collectors.py`: one per source (controller events, controller log,
  Zeek's `modbus.log` and `conn.log`, osquery), reading only the new lines;
- `management.py`: the controller's management API. The collector reads
  identities with their roles, declared posture and dials denied by the posture
  check; the client also has the calls that change roles, close circuits,
  create and delete identities;
- `identities.py`: the list of identities, shared by every component;
- `correlator.py`: which identity is behind an IP, updated event by event. A
  gateway that goes offline keeps its IP until another identity logs in from
  it;
- `normalizer.py`: common format, time order, attribution. Each event is
  marked as observed (recorded outside the gateway) or declared (osquery,
  posture, denied dials);
- `detector.py`: the facts (Modbus writes, a cloned identity in use,
  circuits without Modbus reads, rhythm, a second Modbus connection,
  osquery gone silent or never seen, osquery contradicting the posture, alerts), each with
  the log lines behind it;
- `evaluator.py` and `policy.toml`: the policy engine. Levels trusted,
  suspect, quarantine, blocked; which facts are hard evidence, soft signals
  or alerts, thresholds and actions are all in the policy file;
- `store.py`: facts, decisions, current levels, the administrator's requests
  and the state of every component, so a restart goes on from where it stopped;
- `actuator.py`: in every cycle compares the levels with the controller and acts on
  the difference. Trusted and suspect: role `#gateway-access`. Quarantine: that
  role replaced by `#quarantine`, open circuits closed. Blocked: identity deleted;
- `admin.py`: the admin interface, see below;
- `engine.py`: the polling cycle tying them together;
- `live.py`: the loop on the real clock, run by the container;
- `replay.py`: replays the logs of a run with a simulated clock.

Every line read becomes an event or is counted as discarded, with a reason.

### In the lab

The `trustengine` service starts with the stack, on the `it` network only.
It mounts just its log sources, read-only, and checks the controller's
certificate with the CA that `ziti-setup` saves for it. A cycle runs every
10 s. Its log has one line per new fact, decision and action.

`TRUSTENGINE_MODE` in `.env` is `active`, or `observe` to only record the
decisions. A state belongs to the mode it was created in: change it after a
`down -v`.

Gateways are created with role `#gateway`, which gives no access. The policies
accept only `#gateway-access`, and only the TrustEngine gives it: a new identity
is not let in before the TrustEngine has seen it. If the TrustEngine is stopped,
the gateways already let in go on working and new ones wait. In `observe` mode
`ziti-setup` gives the access.

```sh
docker compose logs -f trustengine
docker compose up -d --build --no-deps trustengine    # after changing its code
docker compose cp trustengine:/state/trustengine.sqlite <file.sqlite>  # copy of its state
```

The state (facts, decisions, actions, levels) is on the `trustengine-state` volume:
it survives restarts, and `down -v` deletes it together with the identities
it is about. After a stop the backlog in the logs is gone through one cycle
at a time; at the very first start older logs only tell which IP belongs to
which identity. A gateway found with role `#quarantine` at the very first start
(the state was lost, the controller was not) starts in quarantine.

### Admin interface

`http://10.19.2.40:8080`, with `TRUSTENGINE_ADMIN_USER` and
`TRUSTENGINE_ADMIN_PWD` from `.env`. It listens only on the `it` network and no
port is published: on Linux the host reaches it directly, the gateways do not.
Plain HTTP: the password is in clear on that network.

It shows levels with their reasons, facts, alerts, decisions and actions.
Quarantine and block are left only from here, with a note: the request is
stored and applied by the loop in its next cycle, and refused if the level has
changed since the page was read.

- quarantine: the gateway goes back to suspect and gets its access back;
- blocked: the TrustEngine creates a new identity and the page offers its
  one-time enrollment token. With the token saved as `gateway-b.jwt`, take it to
  the gateway in place of the old identity:

```sh
docker compose exec -T gateway-b sh -c \
  'cat > /identities/gateway-b.jwt && rm /identities/gateway-b.json' < gateway-b.jwt
docker compose restart gateway-b
rm gateway-b.jwt
```

### On archived runs

With `<run>` a directory holding the logs of a run:

```sh
python3 -m trustengine.engine <run> --state <file.sqlite>  # decisions on a run
python3 -m trustengine.replay <run>                        # summary of a run's events
python3 -m unittest discover -s trustengine/tests -t .     # unit tests
python3 -m trustengine.tests.check_archives <run>...       # decisions against the scenarios
python3 -m trustengine.tests.compare_ip_identity <run>     # check against ip_identity.py
```

The state file must be outside the run directory, which is never written
to. Only `check_archives` and the scripts `run_times.py` and `recovery_times.py`
in `analysis/` read a run's ground truth (`runs/`). `check_archives` expects the outcomes of runs made without the
actuator, where nothing stops the attack.

## Logs

All runtime output lands in `logs/` (gitignored):

| Path | Content |
|---|---|
| `logs/controller/events.json` | controller events: logins, sessions, circuits, online/offline (successes only) |
| `logs/controller/controller.log` | controller process log in JSON: the only place failed logins show up |
| `logs/zeek/<UTC start time>/` | Zeek logs, one directory per Zeek start (`modbus.log` and, for closed connections, `conn.log` are the ones that matter) |
| `logs/osquery/<gateway>/` | `osqueryd` scheduled query results |
| `logs/poller/<gateway>/` | one line per polling cycle |
| `logs/posture/` | `posture_status.sh` exports |
| `logs/identities/` | `export_identities.sh` exports |
| `logs/runs/` | scenario runs: ground truth (`<run id>.jsonl`), the attacker's output, the TrustEngine's state and output |

The historian's own data (readings and a log of every request) is in the
`historian-data` volume.

## Full reset

```sh
docker compose down -v   # wipes the controller's PKI, every identity, the historian and the TrustEngine's state
```
