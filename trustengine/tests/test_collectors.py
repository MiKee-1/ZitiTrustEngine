"""Collectors on small hand-written files."""

import tempfile
import unittest
from pathlib import Path

from trustengine.collectors import JsonCollector, ZeekCollector


class CollectorTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.logs = Path(tmp.name)

    def append(self, name, text):
        path = self.logs / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a") as f:
            f.write(text)

    def test_only_new_lines_are_returned(self):
        c = JsonCollector("s", self.logs, "a.json")
        self.assertEqual(c.poll(), [])   # the file does not exist yet
        self.append("a.json", '{"n": 1}\n')
        self.assertEqual([(r.line, r.data) for r in c.poll()], [(1, {"n": 1})])
        self.append("a.json", '{"n": 2}\n')
        self.assertEqual([(r.line, r.data) for r in c.poll()], [(2, {"n": 2})])
        self.assertEqual(c.poll(), [])

    def test_incomplete_last_line_waits_for_its_end(self):
        c = JsonCollector("s", self.logs, "a.json")
        self.append("a.json", '{"n": 1}\n{"n": ')
        self.assertEqual([r.data for r in c.poll()], [{"n": 1}])
        self.assertEqual(c.incomplete_files(), ["a.json"])
        self.append("a.json", '2}\n')
        self.assertEqual([r.data for r in c.poll()], [{"n": 2}])
        self.assertEqual(c.incomplete_files(), [])

    def test_lines_that_are_not_records_are_counted(self):
        c = JsonCollector("s", self.logs, "a.json")
        self.append("a.json", 'plain text\n\n42\n{"n": 1}\n')
        self.assertEqual(len(c.poll()), 1)
        self.assertEqual(c.lines_read, 4)
        self.assertEqual(c.discarded, {"not JSON": 3})

    def test_replaced_file_is_read_from_the_start(self):
        c = JsonCollector("s", self.logs, "a.json")
        self.append("a.json", '{"n": 1}\n{"n": 2}\n')
        c.poll()
        (self.logs / "a.json").write_text('{"n": 3}\n')
        self.assertEqual([(r.line, r.data) for r in c.poll()], [(1, {"n": 3})])

    def test_zeek_restart_adds_a_directory(self):
        c = ZeekCollector("z", self.logs, "zeek/*/modbus.log")
        self.append("zeek/1/modbus.log", "#path\tmodbus\n#fields\tts\tfunc\n1.5\tREAD\n")
        self.assertEqual([r.data for r in c.poll()], [{"ts": "1.5", "func": "READ"}])
        # A later poll no longer sees the header, and the columns may differ.
        self.append("zeek/1/modbus.log", "2.5\tREAD\nbroken\n#close\tx\n")
        self.append("zeek/2/modbus.log", "#fields\tfunc\tts\nWRITE\t3.5\n")
        self.assertEqual([(r.path, r.data["ts"]) for r in c.poll()],
                         [("zeek/1/modbus.log", "2.5"), ("zeek/2/modbus.log", "3.5")])
        self.assertEqual(c.discarded, {"Zeek header or footer": 4, "wrong number of columns": 1})


if __name__ == "__main__":
    unittest.main()
