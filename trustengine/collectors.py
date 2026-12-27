"""Collectors: read the new lines of each log source.

A collector only knows the syntax of its files (JSON Lines or Zeek's TSV).
What a record means is decided by the normalizer.

Every line read ends up either in a record or in `discarded`, with a reason:
nothing is dropped silently.
"""

import collections
import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Record:
    source: str
    path: str    # relative to the logs directory
    line: int    # 1-based line number
    data: dict


class Discard(Exception):
    """Raised by a parser for a line that is not a record; carries the reason."""


class LineReader:
    """Returns the lines added to a file since the previous call."""

    def __init__(self, path):
        self.path = path
        self.offset = 0        # bytes already consumed
        self.line = 0          # lines already consumed
        self.incomplete = False

    def read_new(self):
        """List of (line number, text)."""
        if self.path.stat().st_size < self.offset:
            # Shorter than what was already read: it is a new file.
            self.offset = self.line = 0
        with open(self.path, "rb") as f:
            f.seek(self.offset)
            data = f.read()
        # The last line may still be being written: without its newline it is
        # left for the next call.
        end = data.rfind(b"\n") + 1
        self.incomplete = end < len(data)
        self.offset += end
        lines = []
        for raw in data[:end].split(b"\n")[:-1]:
            self.line += 1
            lines.append((self.line, raw.decode("utf-8", errors="replace")))
        return lines


class Collector:
    """Reads every file matching a pattern, including those that appear later."""

    def __init__(self, source, logs_dir, pattern):
        self.source = source
        self.logs_dir = Path(logs_dir)
        self.pattern = pattern
        self.readers = {}
        self.lines_read = 0
        self.discarded = collections.Counter()   # reason -> lines

    def poll(self):
        """The records added since the previous call."""
        records = []
        for path in sorted(self.logs_dir.glob(self.pattern)):
            reader = self.readers.setdefault(path, LineReader(path))
            name = str(path.relative_to(self.logs_dir))
            for number, text in reader.read_new():
                self.lines_read += 1
                try:
                    records.append(Record(self.source, name, number, self.parse(name, text)))
                except Discard as reason:
                    self.discarded[str(reason)] += 1
        return records

    def to_state(self):
        """Where reading got to, to go on from there after a restart."""
        return {
            "readers": {str(p.relative_to(self.logs_dir)): {"offset": r.offset, "line": r.line}
                        for p, r in self.readers.items()},
            "lines_read": self.lines_read,
            "discarded": dict(self.discarded),
        }

    def from_state(self, state):
        self.readers = {}
        for name, position in state["readers"].items():
            reader = LineReader(self.logs_dir / name)
            reader.offset, reader.line = position["offset"], position["line"]
            self.readers[self.logs_dir / name] = reader
        self.lines_read = state["lines_read"]
        self.discarded = collections.Counter(state["discarded"])

    def incomplete_files(self):
        """Files whose last line had no newline yet, so was not read."""
        return [str(p.relative_to(self.logs_dir)) for p, r in self.readers.items() if r.incomplete]

    def parse(self, name, text):
        raise NotImplementedError


class JsonCollector(Collector):
    """One JSON object per line."""

    def parse(self, name, text):
        try:
            data = json.loads(text)
        except ValueError:
            raise Discard("not JSON") from None
        if not isinstance(data, dict):
            raise Discard("not JSON")
        return data


class ZeekCollector(Collector):
    """Zeek's TSV: the column names are in the "#fields" line of each file."""

    def __init__(self, source, logs_dir, pattern):
        super().__init__(source, logs_dir, pattern)
        self.fields = {}   # file -> column names

    def parse(self, name, text):
        if text.startswith("#fields\t"):
            self.fields[name] = text.split("\t")[1:]
        if text.startswith("#"):
            raise Discard("Zeek header or footer")
        values = text.split("\t")
        if len(values) != len(self.fields.get(name, [])):
            raise Discard("wrong number of columns")
        return dict(zip(self.fields[name], values))

    # The column names are read once, at the top of each file: after a restart
    # the reading goes on from the middle, so they must be saved too.
    def to_state(self):
        return {**super().to_state(), "fields": self.fields}

    def from_state(self, state):
        super().from_state(state)
        self.fields = state["fields"]


def make_collectors(logs_dir):
    """One collector per source, on the layout of the lab's logs/ directory."""
    return [
        JsonCollector("controller-events", logs_dir, "controller/events.json"),
        JsonCollector("controller-log", logs_dir, "controller/controller.log"),
        # Zeek writes one directory per start.
        ZeekCollector("zeek-modbus", logs_dir, "zeek/*/modbus.log"),
        ZeekCollector("zeek-conn", logs_dir, "zeek/*/conn.log"),
        # One directory per gateway.
        JsonCollector("osquery", logs_dir, "osquery/*/osqueryd.snapshots.log"),
    ]
