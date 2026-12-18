# pylint:disable=missing-class-docstring,protected-access
"""
Test cases for locate_function and the callers that depend on its result at SimProcedure addresses.
"""

from __future__ import annotations

import os
import unittest
from types import SimpleNamespace

import angr
from common import AngrManagementTestCase, create_qapp, open_analyzed_project, test_location

from angrmanagement.data.instance import Instance
from angrmanagement.ui.views import DisassemblyView
from angrmanagement.ui.widgets.qstate_block import QStateBlock
from angrmanagement.utils import locate_function

FAUXWARE = os.path.join(test_location, "x86_64", "fauxware")
PUTS_HOOK = 0x700000


class TestLocateFunction(unittest.TestCase):
    def setUp(self):
        create_qapp()
        self.instance = Instance()
        self.project = angr.Project(FAUXWARE, auto_load_libs=False)
        self.instance.project.am_obj = self.project

    def test_locate_function(self):
        assert locate_function(self.instance, self.project.entry) is None

        self.instance.cfg = self.project.analyses.CFGFast(normalize=True).model
        main = self.project.kb.functions["main"]
        assert locate_function(self.instance, main.addr) is main
        assert locate_function(self.instance, main.addr + 1) is main
        assert locate_function(self.instance, 0x10) is None

        # the start address of a SimProcedure resolves to the SimProcedure function
        assert self.project.is_hooked(PUTS_HOOK)
        puts = locate_function(self.instance, PUTS_HOOK)
        assert puts is not None and puts.addr == PUTS_HOOK and puts.is_simprocedure
        assert locate_function(self.instance, PUTS_HOOK + 1) is None

    def test_state_block_label(self):
        self.instance.cfg = self.project.analyses.CFGFast(normalize=True).model
        main = self.project.kb.functions["main"]
        symexec_view = SimpleNamespace(instance=self.instance)

        def function_label(addr: int) -> str:
            block = QStateBlock(False, symexec_view, state=self.project.factory.blank_state(addr=addr))
            return block._function_str

        assert function_label(main.addr + 1) == "Function: main+1"
        assert function_label(PUTS_HOOK) == "Function: SimProcedure puts"
        assert function_label(0x10) == "Function: Unknown"


class TestLocateFunctionCallers(AngrManagementTestCase):
    def setUp(self):
        super().setUp()
        open_analyzed_project(self.main, FAUXWARE)
        self.workspace = self.main.workspace
        self.instance = self.workspace.main_instance

    def test_undefine_and_define_code_at_simprocedure(self):
        cfg = self.instance.cfg
        node_count = len(cfg.graph)
        for change_code in (self.workspace.undefine_code, self.workspace.define_code):
            change_code(PUTS_HOOK)
            self.workspace.job_manager.join_all_jobs()
            assert PUTS_HOOK not in cfg.memory_data
            assert len(cfg.graph) == node_count
            assert PUTS_HOOK in self.instance.kb.functions

    def test_jump_to_simprocedure_displays_its_function(self):
        view = self.workspace._get_or_create_view("disassembly", DisassemblyView)
        view.display_disasm_graph()
        view.display_function(self.instance.kb.functions["main"])

        assert view.jump_to(PUTS_HOOK)
        assert view.function.am_obj.addr == PUTS_HOOK
        assert view._current_view is view._flow_graph


if __name__ == "__main__":
    unittest.main()
