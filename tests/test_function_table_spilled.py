from __future__ import annotations

import os
import unittest
from unittest import mock

import angr
from angr.knowledge_plugins.functions.function_manager import SpillingFunctionDict
from common import AngrManagementTestCase, test_location
from PySide6.QtCore import Qt

from angrmanagement.ui.views import FunctionsView
from angrmanagement.ui.widgets.qfunction_table import QFunctionTableModel


class TestFunctionTableSpilled(AngrManagementTestCase):
    """The function table on a project whose functions are spilled to disk."""

    def setUp(self):
        super().setUp()
        instance = self.main.workspace.main_instance
        instance.project.am_obj = angr.Project(
            os.path.join(test_location, "x86_64", "fauxware"),
            auto_load_libs=False,
            cache_limits={"functions": 2},
        )
        instance.project.am_event()
        self.main.workspace.job_manager.join_all_jobs()

    def test_size_and_complexity(self):
        funcs = self.main.workspace.main_instance.kb.functions
        function_map = funcs._function_map
        assert isinstance(function_map, SpillingFunctionDict)
        assert len(function_map._spilled_keys) >= len(funcs) - 2

        view = self.main.workspace.view_manager.first_view_in_category("functions")
        assert isinstance(view, FunctionsView)
        model = view._function_table._table_view._model
        size_col, complexity_col = QFunctionTableModel.SIZE_COL, QFunctionTableModel.COMPLEXITY_COL
        # alignment functions are filtered out
        expected = {e.addr: (funcs[e.addr].size, funcs[e.addr].cyclomatic_complexity) for e in model.func_list}
        assert len(expected) > 20

        def shown() -> dict[int, tuple[int, int]]:
            return {
                entry.addr: (
                    int(model.data(model.index(row, size_col), Qt.ItemDataRole.DisplayRole)),
                    int(model.data(model.index(row, complexity_col), Qt.ItemDataRole.DisplayRole)),
                )
                for row, entry in enumerate(model.func_list)
            }

        with mock.patch.object(function_map, "_load_from_lmdb", wraps=function_map._load_from_lmdb) as load:

            def full_loads() -> int:
                return sum(1 for call in load.call_args_list if not call.kwargs.get("meta_only", False))

            model.sort(size_col, Qt.SortOrder.AscendingOrder)
            assert [expected[e.addr][0] for e in model.func_list] == sorted(s for s, _ in expected.values())
            assert shown() == expected
            # at most one full load for each function
            first = full_loads()
            assert 0 < first <= len(expected)

            model.sort(complexity_col, Qt.SortOrder.DescendingOrder)
            assert [expected[e.addr][1] for e in model.func_list] == sorted(
                (c for _, c in expected.values()), reverse=True
            )
            model.sort(size_col, Qt.SortOrder.DescendingOrder)
            assert shown() == expected
            assert full_loads() == first

            # a refresh after a function change drops the cached values
            view.reset_cache_and_refresh()
            assert all(e._size is None and e._cyclomatic_complexity is None for e in model.func_list)
            assert shown() == expected
            assert full_loads() > first


if __name__ == "__main__":
    unittest.main()
