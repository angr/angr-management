# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import unittest

from common import create_qapp
from PySide6.QtCore import QAbstractTableModel, QModelIndex, QRectF, Qt
from PySide6.QtGui import QBrush, QColor, QImage, QPainter, QPalette

from angrmanagement.ui.widgets.qfast_table_view import QFastTableView

WHITE = QColor(255, 255, 255)
RED = QColor(255, 0, 0)
GREEN = QColor(0, 255, 0)
BLUE = QColor(0, 0, 255)


class ColorModel(QAbstractTableModel):
    """A table model with a background color for each row."""

    def __init__(self, backgrounds: list[QColor | QBrush | None]) -> None:
        super().__init__()
        self.backgrounds = backgrounds
        self.index_calls = 0

    def rowCount(self, parent: QModelIndex | None = None) -> int:  # pylint:disable=unused-argument
        return len(self.backgrounds)

    def columnCount(self, parent: QModelIndex | None = None) -> int:  # pylint:disable=unused-argument
        return 2

    def index(self, row: int, column: int, parent: QModelIndex | None = None) -> QModelIndex:
        self.index_calls += 1
        return super().index(row, column, QModelIndex() if parent is None else parent)

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole):
        if role == Qt.ItemDataRole.BackgroundRole:
            return self.backgrounds[index.row()]
        return None

    def set_backgrounds(self, backgrounds: list[QColor | QBrush | None]) -> None:
        self.beginResetModel()
        self.backgrounds = backgrounds
        self.endResetModel()


class TestFastTableViewPainting(unittest.TestCase):
    def setUp(self) -> None:
        create_qapp()
        self.view = QFastTableView()
        self.view.resize(400, 300)
        self.view.set_grid_visible(False)

    def paint(self) -> QImage:
        image = QImage(200, 200, QImage.Format.Format_ARGB32)
        image.fill(WHITE)
        painter = QPainter(image)
        self.view._paint_cells(painter, QRectF(0, 0, 200, 200))
        painter.end()
        return image

    def row_color(self, image: QImage, row: int) -> QColor:
        row_height = QFastTableView.DEFAULT_ROW_HEIGHT
        return image.pixelColor(10, row * row_height + row_height // 2)

    def test_backgrounds_and_selection(self):
        # rows 0 and 3 share one color object
        self.view.setModel(ColorModel([RED, QBrush(GREEN), None, RED, BLUE]))
        self.view._selected_rows = {4}
        image = self.paint()
        assert [self.row_color(image, row) for row in range(4)] == [RED, GREEN, WHITE, RED]
        assert self.row_color(image, 4) == self.view.palette().color(QPalette.ColorRole.Highlight)

    def test_repaint_reuses_model_indexes(self):
        model = ColorModel([RED, GREEN])
        self.view.setModel(model)
        self.paint()
        model.index_calls = 0
        image = self.paint()
        assert model.index_calls == 0
        assert [self.row_color(image, row) for row in range(2)] == [RED, GREEN]

    def test_repaint_after_model_reset(self):
        model = ColorModel([RED, GREEN, BLUE])
        self.view.setModel(model)
        self.paint()
        model.set_backgrounds([BLUE, RED])
        image = self.paint()
        assert [self.row_color(image, row) for row in range(3)] == [BLUE, RED, WHITE]


if __name__ == "__main__":
    unittest.main()
