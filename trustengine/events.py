"""The common event: every source is converted to this one format."""

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

# Trust in the source. "observed" is recorded outside the gateway; "declared"
# is what the gateway says about itself, which a compromised one can forge.
OBSERVED = "observed"
DECLARED = "declared"

# How sure the identity of an event is.
RESOLVED = "resolved"    # exactly one identity
UNKNOWN = "unknown"      # no identity matches
AMBIGUOUS = "ambiguous"  # more than one identity matches


@dataclass(frozen=True)
class Event:
    ts: float                 # seconds since the epoch, UTC
    source: str               # collector that read it, e.g. "zeek-modbus"
    type: str                 # what happened, e.g. "modbus_read"
    trust: str                # OBSERVED or DECLARED
    attribution: str          # RESOLVED, UNKNOWN or AMBIGUOUS
    identity: str | None      # identity name (its id if the name is not known)
    identity_id: str | None
    ip: str | None            # source IP, if the source gives one
    origin: str               # log line it comes from, "file:line"
    details: dict = field(default_factory=dict)

    def to_json(self):
        return json.dumps({"time": format_time(self.ts), **asdict(self)})


def parse_time(rfc3339):
    """Controller time ("2026-10-26T14:17:30.276123456Z") to epoch seconds.

    The controller writes nanoseconds, datetime only takes microseconds.
    """
    head, _, fraction = rfc3339.removesuffix("Z").partition(".")
    micros = (fraction + "000000")[:6]
    return datetime.fromisoformat(f"{head}.{micros}+00:00").timestamp()


def format_time(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
