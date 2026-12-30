"""A second copy of the polling loop, run in a gateway next to the real one.

It is the gateway's own poller.py, unchanged, except for the pid file: with
its own the two do not see each other, while poller.py refuses to start twice.
Copied into a gateway by run.sh and run with the standard interpreter:

    POLL_INTERVAL=10 POLLER_LOG_DIR=/tmp/second-poller python /tmp/second_poller.py
"""

import sys

sys.path.insert(0, "/app")

import poller

poller.PID_FILE = "/tmp/second-poller.pid"
poller.main()
