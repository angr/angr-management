from __future__ import annotations

import contextlib
from array import array
from collections.abc import Iterable, Iterator, Sequence
from functools import partial
from typing import TYPE_CHECKING, overload

from angr.analyses.code_tagging import CodeTags
from angr.rust.utils.demangler import demangle as rust_demangle
from angr.utils.library import get_cpp_function_name
from PySide6.QtCore import QAbstractTableModel, QEvent, Qt
from PySide6.QtGui import QAction, QBrush, QCursor, QPalette
from PySide6.QtWidgets import (
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QMenu,
    QVBoxLayout,
    QWidget,
)

from angrmanagement.config import Conf
from angrmanagement.data.instance import Instance, ObjectContainer
from angrmanagement.ui.icons import icon
from angrmanagement.ui.menus.function_context_menu import FunctionContextMenu
from angrmanagement.ui.toolbars import FunctionTableToolbar
from angrmanagement.ui.widgets.qfast_table_view import QFastTableView
from angrmanagement.ui.widgets.qtext_field import QTextField

if TYPE_CHECKING:
    import PySide6
    import PySide6.QtCore
    import PySide6.QtGui
    from angr.knowledge_plugins.functions import Function, FunctionManager

    from angrmanagement.ui.views.functions_view import FunctionsView
    from angrmanagement.ui.workspace import Workspace


class FunctionTableEntry:
    """
    A single entry in the function table as a proxy for the actual Function object.
    """

    __slots__ = ("_funcman", "addr")

    def __init__(self, funcman: FunctionManager, addr: int) -> None:
        self._funcman = funcman
        self.addr = addr

    def __eq__(self, other: object) -> bool:
        return isinstance(other, FunctionTableEntry) and self.addr == other.addr

    def __hash__(self) -> int:
        return hash(self.addr)

    def _meta_func(self) -> Function | None:
        try:
            return self._funcman.get_by_addr(self.addr, meta_only=True)
        except KeyError:
            return None

    @property
    def is_syscall(self) -> bool:
        return self._funcman.is_syscall_cached(self.addr)

    @property
    def is_plt(self) -> bool:
        return self._funcman.is_plt_cached(self.addr)

    @property
    def is_simprocedure(self) -> bool:
        return self._funcman.is_simprocedure_cached(self.addr)

    @property
    def is_alignment(self) -> bool:
        return self._funcman.is_alignment_cached(self.addr)

    @property
    def from_signature(self) -> str | None:
        return self._funcman.get_from_signature(self.addr)

    @property
    def name(self) -> str:
        return self._funcman.get_func_name(self.addr)

    @property
    def demangled_name(self) -> str:
        return self._funcman.get_func_demangled_name(self.addr) or self.name

    @property
    def tags(self) -> list[str]:
        return list(self._funcman.get_func_tags(self.addr))

    @property
    def size(self) -> int:
        return self._funcman.get_func_size(self.addr) or 0

    @property
    def number_of_blocks(self) -> int:
        return self._funcman.get_func_block_count(self.addr)

    @property
    def cyclomatic_complexity(self) -> int:
        return self._funcman.get_func_cyclomatic_complexity(self.addr) or 0

    @property
    def binary_name(self) -> str:
        funcman = self._funcman
        addr = self.addr
        if funcman.is_simprocedure_cached(addr) and not funcman.is_syscall_cached(addr):
            # the binary name of a hooked function is the library name of its SimProcedure
            func = self._meta_func()
            return (func.binary_name or "") if func is not None else ""
        return funcman.get_binary_name_cached(addr) or ""


class FunctionEntryList(Sequence[FunctionTableEntry]):
    """
    A list of function table entries that only stores the addresses of the functions. Each access creates a new entry.
    """

    __slots__ = ("_funcman", "addrs")

    def __init__(self, funcman: FunctionManager, addrs: Iterable[int] = ()) -> None:
        self._funcman = funcman
        self.addrs = array("Q", addrs)

    def __len__(self) -> int:
        return len(self.addrs)

    @overload
    def __getitem__(self, index: int) -> FunctionTableEntry: ...
    @overload
    def __getitem__(self, index: slice) -> FunctionEntryList: ...

    def __getitem__(self, index: int | slice) -> FunctionTableEntry | FunctionEntryList:
        if isinstance(index, slice):
            return FunctionEntryList(self._funcman, self.addrs[index])
        return FunctionTableEntry(self._funcman, self.addrs[index])

    def __iter__(self) -> Iterator[FunctionTableEntry]:
        funcman = self._funcman
        return (FunctionTableEntry(funcman, addr) for addr in self.addrs)

    def remove(self, addrs: set[int]) -> None:
        self.addrs = array("Q", [addr for addr in self.addrs if addr not in addrs])

    def select(self, entries: Iterable[FunctionTableEntry]) -> FunctionEntryList:
        """
        Make a list of the given entries.
        """
        return FunctionEntryList(self._funcman, (e.addr for e in entries))


class QFunctionTableModel(QAbstractTableModel):
    """
    The table model for QFunctionTable.
    """

    Headers = ["Inline?", "Name", "Tags", "Address", "Binary", "Size", "Blocks", "Complexity"]
    INLINE_COL = 0
    NAME_COL = 1
    TAGS_COL = 2
    ADDRESS_COL = 3
    BINARY_COL = 4
    SIZE_COL = 5
    BLOCKS_COL = 6
    COMPLEXITY_COL = 7

    def __init__(self, workspace: Workspace, instance: Instance, table_view: QFunctionTableView, func_list) -> None:
        super().__init__()

        # _raw_func_list holds every entry; _func_list holds the filtered entries, or None without an active filter
        self._func_list: FunctionEntryList | None = None
        self._raw_func_list: FunctionEntryList | None = func_list
        self._raw_addrs: set[int] = set(func_list.addrs) if func_list is not None else set()
        self.workspace = workspace
        self.instance = instance
        self.table_view = table_view
        self._last_filter_keyword = ""
        self._last_show_alignment: bool | None = True
        self._config = Conf
        self._data_cache = {}

    def __len__(self) -> int:
        if self._func_list is not None:
            return len(self._func_list)
        if self._raw_func_list is not None:
            return len(self._raw_func_list)
        return 0

    @property
    def func_list(self) -> FunctionEntryList | None:
        if self._func_list is not None:
            return self._func_list
        return self._raw_func_list

    @func_list.setter
    def func_list(self, v: FunctionEntryList | None) -> None:
        self._func_list = None
        self._raw_func_list = v
        self._raw_addrs = set(v.addrs) if v is not None else set()
        self._data_cache.clear()
        self.filter(self.table_view.filter_text, show_alignment=self.table_view.show_alignment_functions)

    def set_functions(
        self, raw: FunctionEntryList, raw_addrs: set[int], visible: FunctionEntryList | None, show_alignment: bool
    ) -> None:
        """
        Set the functions of the table. `visible` lists the functions that pass the filter. None if no filter is active.
        """
        self._raw_func_list = raw
        self._raw_addrs = raw_addrs
        self._func_list = visible
        self._last_filter_keyword = ""
        self._last_show_alignment = show_alignment
        self._rows_changed()

    def filter(self, keyword, show_alignment: bool = True) -> None:
        if (not keyword and show_alignment) or self._raw_func_list is None:
            # no active filters; remove the filtering
            self._func_list = None
        else:
            extra_columns = self.workspace.plugins.count_func_columns()
            base_func_list = self._raw_func_list
            if (
                self._last_filter_keyword
                and self._last_filter_keyword in keyword
                and show_alignment == self._last_show_alignment
                and self._func_list is not None
            ):
                # incremental filtering
                base_func_list = self._func_list
            if keyword:
                self._func_list = base_func_list.select(
                    func for func in base_func_list if self._func_visible(func, keyword, show_alignment, extra_columns)
                )
            else:
                # `show_alignment` is False here, so we only hide alignment functions
                is_alignment = self.table_view.function_manager.is_alignment_cached
                self._func_list = FunctionEntryList(
                    self.table_view.function_manager, [addr for addr in base_func_list.addrs if not is_alignment(addr)]
                )

        self._last_filter_keyword = keyword
        self._last_show_alignment = show_alignment
        self._rows_changed()

    def add_functions(self, addrs: Iterable[int]) -> None:
        """
        Append entries for the given function addresses, skipping those already in the table (QFunctionTable reports
        entries hidden at load time as added). Only the new entries are matched against the current filter.
        """
        if self._raw_func_list is None:
            self.func_list = FunctionEntryList(self.table_view.function_manager, addrs)
            return
        funcman = self.table_view.function_manager
        raw_addrs = self._raw_addrs
        new_entries = FunctionEntryList(funcman, (addr for addr in addrs if addr not in raw_addrs))
        self._raw_func_list.addrs.extend(new_entries.addrs)
        raw_addrs.update(new_entries.addrs)

        keyword = self.table_view.filter_text
        show_alignment = self.table_view.show_alignment_functions
        if keyword != self._last_filter_keyword or show_alignment != self._last_show_alignment:
            # the filter changed without filter() being called
            self.filter(keyword, show_alignment=show_alignment)
            return
        if self._func_list is not None:
            extra_columns = self.workspace.plugins.count_func_columns()
            self._func_list.addrs.extend(
                f.addr for f in new_entries if self._func_visible(f, keyword, show_alignment, extra_columns)
            )
        self._data_cache.clear()
        self.table_view.rows_appended()

    def remove_functions(self, addrs: set[int]) -> None:
        if self._raw_func_list is None:
            return
        if self._raw_addrs.isdisjoint(addrs):
            return
        self._raw_func_list.remove(addrs)
        self._raw_addrs.difference_update(addrs)
        if self._func_list is not None:
            self._func_list.remove(addrs)
        self._rows_changed()

    def _rows_changed(self) -> None:
        self._data_cache.clear()
        self.layoutChanged.emit()

    def _func_visible(self, func: FunctionTableEntry, keyword: str, show_alignment: bool, extra_columns: int) -> bool:
        return self._func_match_keyword(func, keyword, extra_columns=extra_columns) and (
            show_alignment or not func.is_alignment
        )

    def clear_data_cache(self):
        self._data_cache = {}

    def row_state(self, row: int) -> tuple:
        """
        Everything about the function in a row that its cells show.
        """
        assert self.func_list is not None
        func = self.func_list[row]
        return (
            func in self.instance.functions_to_inline,
            func.is_syscall,
            func.is_plt,
            func.is_simprocedure,
            func.is_alignment,
            func.from_signature,
            self.workspace.plugins.color_func(func),
            *(self._get_column_text(func, col) for col in range(self.NAME_COL, self.columnCount())),
        )

    def invalidate_entries(self) -> None:
        """
        Drop the values that the model cached about functions.
        """
        self._data_cache.clear()

    def rowCount(self, *args, **kwargs):  # pylint:disable=unused-argument
        if self.func_list is None:
            return 0
        return len(self.func_list)

    def totalCount(self) -> int:
        if self._raw_func_list is None:
            return 0
        return len(self._raw_func_list)

    def columnCount(self, *args, **kwargs):  # pylint:disable=unused-argument
        return len(self.Headers) + self.workspace.plugins.count_func_columns()

    def headerData(self, section, orientation, role=None):  # pylint:disable=unused-argument
        if role != Qt.ItemDataRole.DisplayRole:
            return None

        if section < len(self.Headers):
            return self.Headers[section]
        else:
            try:
                return self.workspace.plugins.get_func_column(section - len(self.Headers))
            except IndexError:
                # Not enough columns
                return None

    def data(self, index, role=None):
        if not index.isValid():
            return None
        if self.func_list is None:
            return None

        row = index.row()
        if row >= len(self):
            return None

        col = index.column()

        # Add CheckStateRole for the "Inline?" column
        if col == self.INLINE_COL and role == Qt.ItemDataRole.CheckStateRole:
            func = self.func_list[row]  # Get the function for the current row
            if func in self.instance.functions_to_inline:
                return Qt.CheckState.Checked
            return Qt.CheckState.Unchecked

        key = (row, col, role)
        if key in self._data_cache:
            value = self._data_cache[key]
        else:
            value = self._data_uncached(row, col, role)
            self._data_cache[key] = value
        return value

    def _data_uncached(self, row, col, role):
        if self.func_list is None:
            return None

        func: FunctionTableEntry = self.func_list[row]

        if role == Qt.ItemDataRole.DisplayRole:
            if col == self.INLINE_COL:
                return None  # Checkbox handles display
            return self._get_column_text(func, col)

        elif role == Qt.ItemDataRole.ForegroundRole:
            if func.is_syscall:
                color = self._config.function_table_syscall_color
            elif func.is_plt:
                color = self._config.function_table_plt_color
            elif func.is_simprocedure:
                color = self._config.function_table_simprocedure_color
            elif func.is_alignment:
                color = self._config.function_table_alignment_color
            else:
                color = self._config.function_table_color

            # for w in widgets:
            #    w.setFlags(w.flags() & ~Qt.ItemIsEditable)
            #    w.setForeground(color)

            return QBrush(color)

        elif role == Qt.ItemDataRole.BackgroundRole:
            color = self.workspace.plugins.color_func(func)
            if color is None and func.from_signature:
                # default colors
                color = self._config.function_table_signature_bg_color
            return color

        elif role == Qt.ItemDataRole.FontRole:
            return Conf.tabular_view_font

        return None

    def sort(self, column, order=None) -> None:
        if self.func_list is None:
            return
        self.layoutAboutToBeChanged.emit()
        reverse = order == Qt.SortOrder.DescendingOrder
        if self._raw_func_list is not None:
            self._raw_func_list = self._raw_func_list.select(
                sorted(self._raw_func_list, key=lambda f: self._get_column_data(f, column), reverse=reverse)
            )
            if self._func_list is not None:
                # the filtered list follows the order of the raw list
                visible = set(self._func_list.addrs)
                self._func_list = self._raw_func_list.select(f for f in self._raw_func_list if f.addr in visible)
        self._data_cache.clear()
        self.layoutChanged.emit()

    #
    # Private methods
    #

    def setData(self, index: PySide6.QtCore.QModelIndex, value, role=Qt.ItemDataRole.EditRole) -> bool:
        if self.func_list is None:
            return False

        if not index.isValid():
            return False

        if role == Qt.ItemDataRole.CheckStateRole and index.column() == self.INLINE_COL:
            func = self.func_list[index.row()]
            if not func:
                return False

            if Qt.CheckState(value) == Qt.CheckState.Checked:
                self.instance.functions_to_inline.add(func)
            else:
                self.instance.functions_to_inline.discard(func)

            self.dataChanged.emit(index, index, [role])
            return True

        return super().setData(index, value, role)

    def flags(self, index: PySide6.QtCore.QModelIndex) -> PySide6.QtCore.Qt.ItemFlags:
        flags = super().flags(index)
        if index.column() == self.INLINE_COL:
            flags |= Qt.ItemFlag.ItemIsUserCheckable
        return flags

    def _get_column_data(self, func: FunctionTableEntry, idx: int):
        if idx == self.INLINE_COL:
            return func in self.instance.functions_to_inline
        elif idx == self.NAME_COL:
            if not self.instance.project.am_none and self.instance.project.is_rust_binary:
                return rust_demangle(func.name)
            name = func.demangled_name
            if name != func.name and " " in name:
                name = get_cpp_function_name(name)
            return name
        elif idx == self.TAGS_COL:
            return func.tags
        elif idx == self.ADDRESS_COL:
            return func.addr
        elif idx == self.BINARY_COL:
            return self._get_binary_name(func)
        elif idx == self.SIZE_COL:
            return func.size
        elif idx == self.BLOCKS_COL:
            return func.number_of_blocks
        elif idx == self.COMPLEXITY_COL:
            return func.cyclomatic_complexity
        else:
            return self.workspace.plugins.extract_func_column(func, idx - len(self.Headers))[0]

    def _get_column_text(self, func: FunctionTableEntry, idx: int):
        if idx < len(self.Headers):
            data = self._get_column_data(func, idx)
            if idx == self.ADDRESS_COL:
                return f"{data:x}"
            elif idx == self.TAGS_COL:
                return self._get_tags_display_string(data)
            else:
                return str(data)

        return self.workspace.plugins.extract_func_column(func, idx - len(self.Headers))[1]

    @staticmethod
    def _get_binary_name(func: FunctionTableEntry) -> str:
        return func.binary_name

    TAG_STRS = {
        CodeTags.HAS_XOR: "Xor",
        CodeTags.HAS_BITSHIFTS: "Shift",
        CodeTags.HAS_SQL: "SQL",
    }

    @classmethod
    def _get_tags_display_string(cls, tags):
        return ", ".join(cls.TAG_STRS.get(t, t) for t in tags)

    def _func_match_keyword(self, func: FunctionTableEntry, keyword: str, extra_columns: int = 0) -> bool:
        """
        Check whether the function matches against the given keyword or not.

        :param func:        The function to match on.
        :param str keyword: The keyword to match against.
        :return:            True if the function matches the keyword, False otherwise.
        :rtype:             bool
        """

        keyword = keyword.lower()

        if not keyword:
            return True
        if func.name is not None and keyword in func.name.lower():
            return True
        demangled_name = func.demangled_name
        if demangled_name and keyword in demangled_name.lower():
            return True
        if isinstance(func.addr, int):
            if keyword in f"{func.addr:x}":
                return True
            if keyword in f"{func.addr:#x}":
                return True
        if func.tags and keyword in ",".join(func.tags).lower():
            return True
        if func.binary_name and keyword in self._get_binary_name(func).lower():
            return True
        if extra_columns > 0:
            for idx in range(extra_columns):
                txt = self.workspace.plugins.extract_func_column(func, idx)[1]
                if txt and keyword in txt.lower():
                    return True
        return False


class QFunctionTableHeaderView(QHeaderView):
    """
    The header for QFunctionTableView.
    """

    def contextMenuEvent(  # type: ignore[reportIncompatibleMethodOverride]  # pylint:disable=unused-argument
        self, event: PySide6.QtGui.QContextMenuEvent
    ) -> None:
        menu = QMenu("Column Menu", self)
        for idx in range(self.model().columnCount()):
            column_text = self.model().headerData(idx, Qt.Orientation.Horizontal, Qt.ItemDataRole.DisplayRole)
            action = QAction(column_text, self)
            action.setCheckable(True)
            hidden = self.isSectionHidden(idx)
            action.setChecked(not hidden)
            action.setEnabled(hidden or self.visibleSectionCount() > 1)
            action.toggled.connect(partial(self.setSectionVisible, idx))
            menu.addAction(action)
        menu.exec_(QCursor.pos())

    def visibleSectionCount(self):
        return self.model().columnCount() - self.hiddenSectionCount()

    def setSectionVisible(self, idx: int, visible) -> None:
        if visible or self.visibleSectionCount() > 1:
            self.setSectionHidden(idx, not visible)


class QFunctionTableView(QFastTableView):
    """
    The table view for QFunctionTable.

    Backed by :class:`QFastTableView`, which renders only the currently visible rows via a
    ``QGraphicsScene`` so that the table stays responsive for binaries with thousands of
    functions.
    """

    _model: QFunctionTableModel

    def __init__(self, parent, workspace: Workspace, instance: Instance, selection_callback=None) -> None:
        header = QFunctionTableHeaderView(Qt.Orientation.Horizontal)
        super().__init__(parent, header=header)
        self.workspace = workspace
        self.instance = instance
        self._context_menu = FunctionContextMenu(workspace, self)

        self._function_table: QFunctionTable = parent
        self._selected_func = ObjectContainer(None, "Currently selected function")
        self._selected_func.am_subscribe(selection_callback)

        header.setSectionsClickable(True)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft)
        header.setSortIndicatorShown(True)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setStretchLastSection(True)
        self.set_row_height(24)

        self.show_alignment_functions = False
        self.filter_text = ""
        self._functions = None
        # What the visible rows showed at the last refresh
        self._refreshed_state: tuple | None = None
        self._model = QFunctionTableModel(self.workspace, self.instance, self, None)

        self.setModel(self._model)

        # Adjusted column widths: Added a width for "Inline?" column (e.g., 30)
        column_widths = [30, 200, 80, 80, 80, 50, 50]  # Shifted original widths
        for idx, width in enumerate(column_widths):
            if idx < self._model.columnCount():  # Ensure we don't go out of bounds
                header.resizeSection(idx, width)

        # slots
        self.row_double_clicked.connect(self._on_function_selected_row)
        self.context_menu_requested.connect(self._on_context_menu_requested)
        self.key_pressed.connect(self._on_key_pressed)

    def refresh(self, added_funcs: Iterable[int] | None = None, removed_funcs: set[int] | None = None) -> None:
        if self._functions is None:
            return
        if added_funcs or removed_funcs:
            # the remaining functions may have changed as well
            self._model.invalidate_entries()
        if added_funcs:
            self._model.add_functions(added_funcs)
        if removed_funcs:
            self._model.remove_functions(removed_funcs)
        # We only repaint when the visible rows changed
        rows = self.visible_rows()
        state = (rows, [self._model.row_state(row) for row in rows])
        if state != self._refreshed_state:
            self._refreshed_state = state
            self._model.invalidate_entries()
            self.viewport_update()

    def rows_appended(self) -> None:
        self._update_scene_geometry()

    def changeEvent(self, event):  # type: ignore
        if event.type() == QEvent.Type.PaletteChange:
            self._model.clear_data_cache()
        super().changeEvent(event)

    @property
    def function_manager(self):
        return self._functions

    @function_manager.setter
    def function_manager(self, functions) -> None:
        self._functions = functions
        self.load_functions()

    def subscribe_func_select(self, callback) -> None:
        self._selected_func.am_subscribe(callback)

    def filter(self, keyword, show_alignment: bool = True) -> None:
        self.filter_text = keyword
        self._model.filter(keyword, show_alignment=show_alignment)

    def jump_to_result(self, index: int = 0) -> None:
        if self._model.func_list is not None and len(self._model.func_list) > index:
            func_entry = self._model.func_list[index]
            self._selected_func.am_obj = self._functions.get_by_addr(func_entry.addr)
            self._selected_func.am_event(func=self._selected_func.am_obj)

    def set_functions(
        self, functions: FunctionManager, raw: FunctionEntryList, raw_addrs: set[int], visible: FunctionEntryList | None
    ) -> None:
        self._functions = functions
        self.filter_text = ""
        self._model.set_functions(raw, raw_addrs, visible, self.show_alignment_functions)

    def load_functions(self) -> None:
        """
        Load all functions from FunctionManager and create table entries for them.
        """
        if self._functions is None:
            # no function manager (e.g., the project was closed): empty the table
            self._model.func_list = None
            return
        self._model.func_list = FunctionEntryList(self._functions, self._functions)

    def _on_function_selected_row(self, row: int) -> None:
        if self._model.func_list is None or self._functions is None:
            return
        if not 0 <= row < len(self._model.func_list):
            return
        func_entry = self._model.func_list[row]
        self._selected_func.am_obj = self._functions.get_by_addr(func_entry.addr)
        self._selected_func.am_event(func=self._selected_func.am_obj)

    def _on_key_pressed(self, text: str) -> None:
        # show the filtering text box
        self._function_table.show_filter_box(prefix=text)

    def _on_context_menu_requested(self, global_pos: PySide6.QtCore.QPoint) -> None:
        funcs = []
        func_list = self._model.func_list
        if func_list is not None and self.instance.kb is not None and self.instance.kb.functions is not None:
            for row in self.selected_rows():
                if 0 <= row < len(func_list):
                    with contextlib.suppress(KeyError):
                        funcs.append(self.instance.kb.functions[func_list[row].addr])
        self._context_menu.set(funcs).qmenu().popup(global_pos)


class QFunctionTableFilterBox(QLineEdit):
    """
    The filter box for QFunctionTable.
    """

    def __init__(self, parent) -> None:
        super().__init__()

        self._table = parent

        self.installEventFilter(self)

    def eventFilter(self, _, event) -> bool:
        if event.type() == QEvent.Type.KeyPress and event.key() == Qt.Key.Key_Escape:
            if self.text():
                self.setText("")
            else:
                self._table.clear_filter_box()
            return True

        return False


class QFunctionTable(QWidget):
    """
    Implements a table for listing function details.
    """

    # The maximum number of functions in each step of `load_functions_steps`
    LOAD_CHUNK = 4000

    def __init__(self, parent, instance: Instance, selection_callback=None) -> None:
        super().__init__(parent)
        self.instance = instance

        self._view: FunctionsView = parent
        self._table_view: QFunctionTableView
        self._filter_box: QFunctionTableFilterBox
        self._toolbar: FunctionTableToolbar
        self._status_label: QTextField

        # function_manager.changes_since() cursor of the loaded function list
        self._changes_cursor: tuple[int, int] | None = None

        self._init_widgets(selection_callback)

    @property
    def show_alignment_functions(self):
        return self._table_view.show_alignment_functions

    @property
    def function_manager(self) -> FunctionManager | None:
        if self._table_view is not None:
            return self._table_view.function_manager
        return None

    @function_manager.setter
    def function_manager(self, v: FunctionManager | None):
        if self._table_view is None:
            raise ValueError("QFunctionTableView is uninitialized.")
        # We take the cursor first so that we do not miss a function that is added in between
        self._changes_cursor = v.changes_cursor() if v is not None else None
        self._table_view.function_manager = v
        text = self._filter_box.text()
        if text != self._table_view.filter_text:
            self.filter_functions(text)
        else:
            self.update_displayed_function_count()

    #
    # Public methods
    #

    def load_functions_steps(self, functions: FunctionManager) -> Iterator[None]:
        """
        Set the function manager like the `function_manager` property, but in steps so that the GUI thread can handle
        other events in between.
        """
        if self._filter_box.text():
            self.function_manager = functions
            return
        # We take the cursor first so that we do not miss a function that is added in between
        cursor = functions.changes_cursor()
        addrs = list(functions)
        yield
        raw = FunctionEntryList(functions, addrs)
        raw_addrs = set(addrs)
        yield
        show_alignment = self._table_view.show_alignment_functions
        visible = None
        if not show_alignment:
            visible = FunctionEntryList(functions)
            is_alignment = functions.is_alignment_cached
            for i in range(0, len(addrs), self.LOAD_CHUNK):
                visible.addrs.extend([addr for addr in addrs[i : i + self.LOAD_CHUNK] if not is_alignment(addr)])
                yield
        if self._filter_box.text() or show_alignment != self._table_view.show_alignment_functions:
            # The user changed the filter in the meantime
            self.function_manager = functions
            return
        self._changes_cursor = cursor
        self._table_view.set_functions(functions, raw, raw_addrs, visible)
        self.update_displayed_function_count()

    def refresh(self) -> None:
        fm = self.function_manager
        if fm is None:
            return
        changes = fm.changes_since(self._changes_cursor) if self._changes_cursor is not None else None
        if changes is None:
            # the function manager's address index was replaced or cleared
            self.function_manager = fm
            return
        added_funcs, removed_funcs, self._changes_cursor = changes
        self._table_view.refresh(added_funcs=added_funcs, removed_funcs=set(removed_funcs))
        self.update_displayed_function_count()

    def show_filter_box(self, prefix: str = "") -> None:
        if prefix:
            self._filter_box.setText(prefix)
        self._filter_box.show()
        self._filter_box.setFocus()

    def clear_filter_box(self) -> None:
        self._filter_box.setText("")
        self._table_view.setFocus()

    def toggle_show_alignment_functions(self) -> None:
        self._table_view.show_alignment_functions = not self._table_view.show_alignment_functions
        self.filter_functions(self._filter_box.text())
        self.update_displayed_function_count()

    def subscribe_func_select(self, callback) -> None:
        self._table_view.subscribe_func_select(callback)

    def update_displayed_function_count(self) -> None:
        cnt = self._table_view._model.rowCount()
        total_cnt = self._table_view._model.totalCount()
        if self.function_manager is None:
            self._status_label.set_text("")
            return
        if cnt == total_cnt:
            self._status_label.set_text(f"{cnt} functions")
        else:
            self._status_label.set_text(f"{cnt}/{total_cnt} functions")

    def filter_functions(self, text: str) -> None:
        self._table_view.filter(text, show_alignment=self._table_view.show_alignment_functions)
        self.update_displayed_function_count()

    #
    # Private methods
    #

    def _init_widgets(self, selection_callback=None) -> None:
        # function table view
        self._table_view = QFunctionTableView(self, self._view.workspace, self.instance, selection_callback)

        # filter text box
        self._filter_box = QFunctionTableFilterBox(self)
        self._filter_box.setClearButtonEnabled(True)
        self._filter_box.addAction(
            icon("search", color_role=QPalette.ColorRole.PlaceholderText), QLineEdit.ActionPosition.LeadingPosition
        )
        self._filter_box.setPlaceholderText("Filter by name...")
        self._filter_box.textChanged.connect(self._on_filter_box_text_changed)
        self._filter_box.returnPressed.connect(self._on_filter_box_return_pressed)

        # toolbar
        self._toolbar = FunctionTableToolbar(self)

        self._status_label = QTextField(width=160)

        status_lyt = QHBoxLayout()
        status_lyt.setContentsMargins(3, 3, 3, 3)
        status_lyt.setSpacing(3)
        status_lyt.addWidget(self._toolbar.qtoolbar())
        status_lyt.addWidget(self._filter_box)
        status_lyt.addWidget(self._status_label)

        # layout
        layout = QVBoxLayout()
        layout.addLayout(status_lyt)
        layout.addWidget(self._table_view)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        self.setLayout(layout)

    #
    # Events
    #

    def _on_filter_box_text_changed(self, text: str) -> None:
        self.filter_functions(text)

    def _on_filter_box_return_pressed(self) -> None:
        self._table_view.jump_to_result()
        self.clear_filter_box()
