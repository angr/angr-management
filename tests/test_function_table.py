# pylint:disable=missing-class-docstring,wrong-import-order,protected-access
from __future__ import annotations

import os
import unittest
from typing import TYPE_CHECKING
from unittest import mock

import angr
from angr.knowledge_plugins.functions.function_manager import SpillingFunctionDict
from common import AngrManagementTestCase, test_location
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from angrmanagement.ui.views import FunctionsView

if TYPE_CHECKING:
    from angrmanagement.ui.widgets.qfunction_table import QFunctionTable


class TestFunctionTableIncrementalRefresh(AngrManagementTestCase):
    """
    The functions table grows incrementally while functions are being added (as during CFG recovery).
    """

    def setUp(self):
        super().setUp()
        self.proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        self.funcs = self.proj.kb.functions
        view = self.main.workspace.view_manager.first_view_in_category("functions")
        assert isinstance(view, FunctionsView)
        self.table: QFunctionTable = view._function_table
        self._next_addr = 0x500000

    def _add(self, n: int, alignment: bool = False, name: str | None = None) -> list[int]:
        addrs = []
        for _ in range(n):
            addr = self._next_addr
            self._next_addr += 0x10
            func = self.funcs.function(addr=addr, create=True, name=name)
            assert func is not None
            func.is_alignment = alignment
            addrs.append(addr)
        return addrs

    def _rows(self) -> list[int]:
        func_list = self.table._table_view._model.func_list
        assert func_list is not None
        return [f.addr for f in func_list]

    def _raw(self) -> list[int]:
        raw = self.table._table_view._model._raw_func_list
        assert raw is not None
        return [f.addr for f in raw]

    def test_alignment_toggle_during_recovery(self):
        normal = self._add(3)
        align = self._add(2, alignment=True)
        self.table.function_manager = self.funcs
        # two refreshes: the second one used to drop the hidden entries of the first from the raw list
        normal += self._add(4)
        align += self._add(3, alignment=True)
        self.table.refresh()
        normal += self._add(2)
        align += self._add(1, alignment=True)
        self.table.refresh()

        assert not self.table.show_alignment_functions
        assert sorted(self._rows()) == sorted(normal)
        assert sorted(self._raw()) == sorted(self.funcs.function_addrs_set.copy())
        assert self.table._table_view._model.totalCount() == len(self.funcs)

        self.table.toggle_show_alignment_functions()
        assert sorted(self._rows()) == sorted(normal + align)
        self.table.toggle_show_alignment_functions()
        assert sorted(self._rows()) == sorted(normal)

    def test_incremental_matches_full_filter(self):
        self._add(3, name="foo_a")
        self._add(2, name="bar_a")
        self._add(1, alignment=True, name="foo_align")
        self.table.function_manager = self.funcs
        self.table.filter_functions("foo")
        self._add(3, name="foo_b")
        self._add(2, name="bar_b")
        self._add(1, alignment=True, name="foo_align_b")
        self.table.refresh()
        incremental = self._rows()
        assert len(incremental) == 6

        # a full re-filter yields the same rows in the same order
        self.table.filter_functions("")
        self.table.filter_functions("foo")
        assert self._rows() == incremental

        removed = incremental[1]
        del self.funcs[removed]
        self.table.refresh()
        assert removed not in self._rows()
        assert removed not in self._raw()
        assert self._rows() == [a for a in incremental if a != removed]

    def test_add_and_remove_in_one_refresh(self):
        addrs = self._add(3)
        self.table.function_manager = self.funcs
        # the function count does not change
        del self.funcs[addrs[0]]
        new = self._add(1)
        self.table.refresh()
        assert sorted(self._raw()) == sorted(self.funcs.function_addrs_set.copy())
        assert addrs[0] not in self._raw() and new[0] in self._raw()

    def test_scroll_position_starts_at_zero(self):
        bars = self.table._table_view._gview.horizontalScrollBar(), self.table._table_view._gview.verticalScrollBar()
        self.main.show()
        QApplication.processEvents()
        assert [bar.value() for bar in bars] == [0, 0]
        self._add(200)
        self.table.function_manager = self.funcs
        QApplication.processEvents()
        assert [bar.value() for bar in bars] == [0, 0]
        assert all(bar.maximum() > 0 for bar in bars)

    def test_refresh_repaints_only_changed_rows(self):
        view = self.table._table_view
        first = self._add(200)
        self.table.function_manager = self.funcs
        self.table.refresh()
        assert 0 < len(view.visible_rows()) < 200
        with mock.patch.object(view, "viewport_update") as update:
            # the new rows are below the visible rows
            self._add(50)
            self.table.refresh()
            update.assert_not_called()
            assert view._scene.sceneRect().height() == 250 * view._row_height

            self.funcs.get_by_addr(first[0]).name = "renamed"
            self.table.refresh()
            update.assert_called_once()

    def test_reload_on_invalid_cursor(self):
        self._add(3)
        self.table.function_manager = self.funcs
        self.funcs.clear()
        new = self._add(2)
        self.table.refresh()
        assert self._raw() == new

    def test_alignment_filter_does_not_load_spilled_functions(self):
        normal = self._add(4)
        align = self._add(3, alignment=True)
        self.funcs.cache_limit = 2
        function_map = self.funcs._function_map
        assert isinstance(function_map, SpillingFunctionDict)
        assert self.funcs.spilled_function_count > 0

        def no_load(*args, **kwargs):
            raise AssertionError("a function was loaded")

        function_map._load_from_lmdb = no_load  # type: ignore[method-assign]
        self.table.function_manager = self.funcs
        assert sorted(self._rows()) == sorted(normal)
        self.table.toggle_show_alignment_functions()
        assert sorted(self._rows()) == sorted(normal + align)

    def _forbid_loads(self) -> None:
        self.funcs.cache_limit = 2
        function_map = self.funcs._function_map
        assert isinstance(function_map, SpillingFunctionDict)
        assert self.funcs.spilled_function_count > 0

        def no_load(*args, **kwargs):
            raise AssertionError("a function was loaded")

        function_map._load_from_lmdb = no_load  # type: ignore[method-assign]

    def test_names_and_tags_do_not_load_spilled_functions(self):
        addrs = self._add(4, name="_ZN3foo3barEv")
        self.funcs[addrs[0]].tags = ("HAS_XOR",)
        self._forbid_loads()
        self.table.function_manager = self.funcs
        model = self.table._table_view._model
        entries = model.func_list
        assert entries is not None
        assert [e.demangled_name for e in entries] == ["foo::bar()"] * 4
        assert [e.tags for e in entries] == [["HAS_XOR"], [], [], []]
        model.sort(model.NAME_COL, Qt.SortOrder.AscendingOrder)
        model.sort(model.TAGS_COL, Qt.SortOrder.AscendingOrder)
        self.table.filter_functions("no_such_name")
        assert self._rows() == []
        self.table.filter_functions("xor")
        assert self._rows() == [addrs[0]]

    def test_binary_names(self):
        self.proj.analyses.CFGFast(normalize=True)
        self.funcs = self.proj.kb.functions
        expected = {addr: func.binary_name or "" for addr, func in self.funcs.items()}
        hooked = [addr for addr, func in self.funcs.items() if func.is_simprocedure and not func.is_syscall]
        assert hooked and len(set(expected.values())) > 1
        self._add(4)
        self._forbid_loads()
        function_map = self.funcs._function_map
        assert isinstance(function_map, SpillingFunctionDict)
        self.table.function_manager = self.funcs
        entries = self.table._table_view._model._raw_func_list
        assert entries is not None
        spilled = function_map._spilled_keys
        plain = [e for e in entries if e.addr in expected and e.addr in spilled and e.addr not in hooked]
        assert plain
        assert all(e.binary_name == expected[e.addr] for e in plain)
        # hooked functions are loaded for the library name of their SimProcedure
        del function_map._load_from_lmdb
        assert all(e.binary_name == expected[e.addr] for e in entries if e.addr in hooked)

    def test_sizes_do_not_load_spilled_functions(self):
        self.proj.analyses.CFGFast(normalize=True)
        self.funcs = self.proj.kb.functions
        expected = {addr: (func.size, func.cyclomatic_complexity) for addr, func in self.funcs.items()}
        self._forbid_loads()
        self.table.function_manager = self.funcs
        model = self.table._table_view._model
        model.sort(model.SIZE_COL, Qt.SortOrder.DescendingOrder)
        model.sort(model.COMPLEXITY_COL, Qt.SortOrder.DescendingOrder)
        entries = model._raw_func_list
        assert entries is not None
        assert {e.addr: (e.size, e.cyclomatic_complexity) for e in entries} == expected
        assert [e.cyclomatic_complexity for e in entries] == sorted((c for _, c in expected.values()), reverse=True)

    def test_reload_filters_once(self):
        self._add(3)
        self._add(2, alignment=True)
        model = self.table._table_view._model
        with mock.patch.object(model, "filter", wraps=model.filter) as filter_:
            self.table.function_manager = self.funcs
        assert filter_.call_count == 1
        assert len(self._rows()) == 3

    def test_sort_reads_each_key_once(self):
        normal = self._add(4)
        self._add(3, alignment=True)
        self.table.function_manager = self.funcs
        model = self.table._table_view._model
        with mock.patch.object(model, "_get_column_data", wraps=model._get_column_data) as get_data:
            model.sort(model.ADDRESS_COL, Qt.SortOrder.DescendingOrder)
        assert get_data.call_count == len(self.funcs)
        assert self._rows() == sorted(normal, reverse=True)
        assert self._raw() == sorted(self.funcs.function_addrs_set.copy(), reverse=True)
        model.sort(model.ADDRESS_COL, Qt.SortOrder.AscendingOrder)
        assert self._rows() == sorted(normal)


if __name__ == "__main__":
    unittest.main()
