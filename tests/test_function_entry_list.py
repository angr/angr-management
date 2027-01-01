from __future__ import annotations

import unittest

import angr

from angrmanagement.ui.widgets.qfunction_table import FunctionEntryList, FunctionTableEntry


class TestFunctionEntryList(unittest.TestCase):
    def test_entries(self):
        proj = angr.load_shellcode(b"\x90\xc3", "AMD64")
        funcman = proj.kb.functions
        entries = FunctionEntryList(funcman, [3, 1, 2])
        assert [e.addr for e in entries] == [3, 1, 2]
        assert entries[1].addr == 1 and entries[-1].addr == 2
        assert entries[1] == entries[1] and entries[1] in {entries[1]}
        assert list(entries.select(e for e in entries if e.addr > 1).addrs) == [3, 2]
        assert list(entries[1:].addrs) == [1, 2]
        assert FunctionTableEntry(funcman, 1) != entries[0]


if __name__ == "__main__":
    unittest.main()
