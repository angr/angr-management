from __future__ import annotations

import logging
import time
from threading import Lock, Thread
from typing import TYPE_CHECKING

import cle
from angr.analyses.cfg.cfb import CFBlanket, CFBObjectBatch
from angr.block import Block
from angr.knowledge_plugins.cfg import MemoryData, MemoryDataSort
from PySide6.QtCore import QEvent, QMarginsF, QPoint, QPointF, QRectF, QSize, Qt
from PySide6.QtGui import QBrush, QColor, QPen, QPolygonF
from PySide6.QtWidgets import (
    QGraphicsItem,
    QGraphicsPolygonItem,
    QGraphicsRectItem,
    QGraphicsScene,
    QGraphicsView,
    QHBoxLayout,
    QWidget,
)
from sortedcontainers import SortedDict

from angrmanagement.config import Conf
from angrmanagement.data.object_container import ObjectContainer
from angrmanagement.data.tagged_interval_map import TaggedIntervalMap
from angrmanagement.logic.threads import gui_thread_schedule, gui_thread_schedule_async
from angrmanagement.utils.daemon_thread import start_daemon_thread

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

    from angr.analyses.cfg.cfb import MemoryRegion

    from angrmanagement.data.instance import Instance


log = logging.getLogger(name=__name__)


_MEMORY_DATA_TAG_BITS = {
    MemoryDataSort.String: 2,
    MemoryDataSort.UnicodeString: 2,
}


def _get_tags_for_item(item) -> int | None:
    """
    Generate bit mask based for the type of item provided, or None if it could not be mapped.
    """
    if isinstance(item, Block):
        return 1
    if isinstance(item, MemoryData):
        return 1 << _MEMORY_DATA_TAG_BITS.get(item.sort, 1)
    return None


# the CFBlanket classes that have feature-map tags (see _get_tags_for_class)
_FEATURE_MAP_CLASSES = (CFBlanket.CLASS_BLOCK, CFBlanket.CLASS_MD)
_BLOCK_CLASSES = (CFBlanket.CLASS_BLOCK,)
_MEMORY_DATA_CLASSES = (CFBlanket.CLASS_MD,)
_BLOCK_TAGS = 1


def _get_tags_for_class(cls: int, sort: str | None) -> int | None:
    """
    _get_tags_for_item for an item that CFBlanket.intervals() describes by class and MemoryData sort.
    """
    if cls == CFBlanket.CLASS_BLOCK:
        return 1
    if cls == CFBlanket.CLASS_MD:
        return 1 << _MEMORY_DATA_TAG_BITS.get(sort, 1)
    return None


def _get_feature_tag_colors() -> list[QColor]:
    """
    Generate list of colors corresponding to each tag bit.
    """
    return [
        Conf.feature_map_regular_function_color,
        Conf.feature_map_data_color,
        Conf.feature_map_string_color,
    ]


class FeatureMapPalette:
    """
    Generates QBrushes based on feature tag bit mask.
    """

    def __init__(self) -> None:
        self._feature_colors = _get_feature_tag_colors()
        self._brush_cache = {}

    def __getitem__(self, tags):
        return self._get_brush_for_tags_cached(tags)

    def _get_brush_for_tags_cached(self, tags: int) -> QBrush:
        brush = self._brush_cache.get(tags, None)
        if brush is None:
            brush = self._get_brush_for_tags(tags)
            self._brush_cache[tags] = brush
        return brush

    def _get_brush_for_tags(self, tags: int) -> QBrush:
        return QBrush(self._blend_colors(self._get_colors_for_tags(tags)))

    def _get_colors_for_tags(self, tags: int) -> list[QColor]:
        return [self._feature_colors[i] for i in range(len(self._feature_colors)) if tags & (1 << i)]

    @staticmethod
    def _blend_colors(colors):
        nc = len(colors)
        return QColor(
            round(sum(c.red() for c in colors) / nc),
            round(sum(c.green() for c in colors) / nc),
            round(sum(c.blue() for c in colors) / nc),
            255,
        )


class FeatureMapItem(QGraphicsItem):
    """
    Feature map item to be rendered in graphics scene.

    The feature map will be rendered horizontally, with addresses increasing from left to right.
    """

    ZVALUE_HOVER = 1
    ZVALUE_CURSOR = 2
    # The size of the address range that one step of a feature map rebuild reads from the CFB.
    REBUILD_WINDOW = 1 << 18
    # The seconds that reload() spends on a feature map rebuild before a background thread takes over.
    REBUILD_SYNC_BUDGET = 0.03
    # The maximum seconds that the background thread waits for an idle GUI thread before each rebuild step.
    REBUILD_GUI_WAIT = 0.1
    # The seconds for which a painted LOD without a feature map may lag behind the CFB.
    LAZY_LOD_MAX_AGE = 0.25
    # The size above which an object is also recorded in `_long_objects`.
    # `_lazy_lod_pieces` only reads the CFB objects that start at most this many bytes before the painted range.
    LONG_OBJECT_SIZE = 1 << 12

    def __init__(self, instance: Instance, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.instance = instance

        self.setFlag(
            QGraphicsItem.GraphicsItemFlag.ItemUsesExtendedStyleOption, True
        )  # Give me more specific paint update rect info
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemClipsToShape, True)
        self.setAcceptHoverEvents(True)

        self.addr = ObjectContainer(None, name="The current address of the Feature Map.")

        self._width: int = 1
        self._height: int = 1
        self._pressed: bool = False

        self._last_refresh_timestamp: float = 0
        self._refresh_pending: bool = False
        self._min_cfb_time_between_refresh: float = 1 / 30

        self._addr_to_region: SortedDict = SortedDict()  # SortedDict[int, "MemoryRegion"]
        self._region_to_position: Mapping[MemoryRegion, float] = {}
        self._region_to_width: Mapping[MemoryRegion, float] = {}
        self._position_to_region: SortedDict = SortedDict()  # SortedDict[int, "MemoryRegion"]

        self._cursor_addrs: list[int] = []
        self._cursor_items: list[QGraphicsItem] = []
        self._hover_region: MemoryRegion | None = None
        self._hover_region_item: QGraphicsItem | None = None

        self._feature_palette: FeatureMapPalette
        self._refresh_palette()

        self._nbits_per_lod: list[int] = [13, 12, 8, 6, 4, 0]
        # LODs at or after this index have no feature map. We read their intervals from the CFB when painting.
        self._first_lazy_lod: int = next(i for i, nbits in enumerate(self._nbits_per_lod) if nbits <= 6)
        # The feature maps of the LODs before `_first_lazy_lod`
        self._cfb_feature_maps: list[TaggedIntervalMap]
        # The objects that are larger than `LONG_OBJECT_SIZE`
        self._long_objects: TaggedIntervalMap
        self._cfb_feature_maps_lock: Lock = Lock()
        # The CFB that the feature maps describe
        self._feature_maps_cfb: CFBlanket | None = None
        self._rebuild_id: int = 0
        self._rebuild_thread: Thread | None = None
        # True when the GUI thread waits for the rebuild
        self._rebuild_urgent: bool = False
        # The `_tagged_pieces` results of the objects that were added to the CFB during the current rebuild.
        # None when no rebuild is running.
        self._rebuild_backlog: list[tuple[list[tuple[int, int, int]], list[tuple[int, int, int]]]] | None = None
        # Incremented whenever the CFB changes
        self._cfb_revision: int = 0
        # The last result of `_lazy_lod_pieces` with its LOD, its address range, its CFB revision, and its time
        self._lazy_lod_cache: tuple[tuple[int, int, int], int, float, list[tuple[int, int, int]]] | None = None
        self._clear_cfb_feature_maps()

        self._register_events()
        self.reload()

    def _register_events(self) -> None:
        self.instance.cfb.am_subscribe(self._on_cfb_event)

    def reload(self) -> None:
        self._clear_hover_region()
        self._rebuild_cfb_feature_maps()
        self.refresh()

    def set_cursor_addrs(self, cursor_addrs) -> None:
        self._cursor_addrs = cursor_addrs
        self._create_cursor_items()
        self.update()

    def refresh(self) -> None:
        self._layout_regions()
        self._create_hover_item()
        self._create_cursor_items()
        self.update()

        self._last_refresh_timestamp = time.time()
        self._refresh_pending = False

    def _refresh_palette(self) -> None:
        self._feature_palette = FeatureMapPalette()

    @property
    def width(self) -> int:
        return self._width

    @width.setter
    def width(self, value: int) -> None:
        self.prepareGeometryChange()
        self._width = value

    @property
    def height(self) -> int:
        return self._height

    @height.setter
    def height(self, value: int) -> None:
        self.prepareGeometryChange()
        self._height = value

    def boundingRect(self) -> QRectF:
        return QRectF(0, 0, self._width, self._height)

    def _on_cfb_event(self, **kwargs) -> None:
        if "objects_added" in kwargs:  # Called by task thread
            objs = kwargs.get("objects_added")
            nbits = self._nbits_per_lod[self._first_lazy_lod - 1]
            if isinstance(objs, CFBObjectBatch):
                # without creating the objects
                pieces, long_objects = self._tagged_pieces(
                    objs.intervals(classes=_BLOCK_CLASSES), objs.intervals(classes=_MEMORY_DATA_CLASSES), nbits
                )
            else:
                intervals = []
                for addr, item in objs:
                    tags = _get_tags_for_item(item)
                    if tags is None or not item.size:
                        continue
                    intervals.append((addr, item.size, tags))
                pieces = TaggedIntervalMap.coalesce(intervals, nbits)
                long_objects = [i for i in intervals if i[1] > self.LONG_OBJECT_SIZE]
            added = bool(pieces)
            if added:
                with self._cfb_feature_maps_lock:
                    self._add_pieces(self._cfb_feature_maps, self._long_objects, pieces, long_objects)
                    if self._rebuild_backlog is not None:
                        self._rebuild_backlog.append((pieces, long_objects))
                    self._cfb_revision += 1

            if (
                added
                and not self._refresh_pending
                and time.time() - self._last_refresh_timestamp > self._min_cfb_time_between_refresh
            ):
                self._refresh_pending = True
                gui_thread_schedule_async(self.refresh)
        elif not kwargs:
            self.reload()

    def _clear_cfb_feature_maps(self) -> None:
        self._cfb_feature_maps = [TaggedIntervalMap(nbits) for nbits in self._nbits_per_lod[: self._first_lazy_lod]]
        self._long_objects = TaggedIntervalMap()

    @staticmethod
    def _add_pieces(
        maps: list[TaggedIntervalMap],
        long_objects_map: TaggedIntervalMap,
        pieces: list[tuple[int, int, int]],
        long_objects: list[tuple[int, int, int]],
    ) -> None:
        for fm in maps:
            fm.add_many(pieces)
        if long_objects:
            long_objects_map.add_many(long_objects)

    @classmethod
    def _tagged_pieces(
        cls, block_rows, memory_data_rows, nbits: int
    ) -> tuple[list[tuple[int, int, int]], list[tuple[int, int, int]]]:
        """
        Convert CFBlanket.intervals() rows of blocks and of memory data to (addr, size, tags) pieces binned to
        2^nbits. A feature map with at least `nbits` binning bits gets the same content from the pieces as from the
        rows.

        :return: The pieces, and the (addr, size, tags) of the rows that are larger than `LONG_OBJECT_SIZE`.
        """
        pieces: list[tuple[int, int, int]] = []
        long_objects: list[tuple[int, int, int]] = []
        if block_rows:
            addrs, sizes, _, _ = zip(*block_rows, strict=True)
            if None in sizes or min(sizes) <= 0:
                spans = [(addr, size) for addr, size in zip(addrs, sizes, strict=True) if size]
                addrs, sizes = zip(*spans, strict=True) if spans else ((), ())
            pieces = [(addr, size, _BLOCK_TAGS) for addr, size in TaggedIntervalMap.bin_spans(addrs, sizes, nbits)]
            if sizes and max(sizes) > cls.LONG_OBJECT_SIZE:
                long_objects = [
                    (addr, size, _BLOCK_TAGS)
                    for addr, size in zip(addrs, sizes, strict=True)
                    if size > cls.LONG_OBJECT_SIZE
                ]
        if not memory_data_rows:
            return pieces, long_objects
        for addr, size, obj_cls, sort in memory_data_rows:
            tags = _get_tags_for_class(obj_cls, sort)
            if tags is None or not size:
                continue
            pieces.append((addr, size, tags))
            if size > cls.LONG_OBJECT_SIZE:
                long_objects.append((addr, size, tags))
        return TaggedIntervalMap.coalesce(pieces, nbits), long_objects

    def _lazy_lod_pieces(self, lod: int, min_addr: int, max_addr: int) -> list[tuple[int, int, int]]:
        """
        The (addr, size, tags) pieces of a LOD without a feature map that overlap [min_addr, max_addr].
        """
        key = (lod, min_addr, max_addr)
        now = time.monotonic()
        cache = self._lazy_lod_cache
        if (
            cache is not None
            and cache[0] == key
            and (cache[1] == self._cfb_revision or now - cache[2] < self.LAZY_LOD_MAX_AGE)
        ):
            return cache[3]
        cfb = self.instance.cfb.am_obj
        nbits = self._nbits_per_lod[lod]
        # Every object in the first and the last bin contributes tags
        bin_mask = (1 << nbits) - 1
        first = min_addr & ~bin_mask
        maximum = max_addr | bin_mask
        # An object that starts before the first bin may overlap it
        minimum = max(first - self.LONG_OBJECT_SIZE, 0)
        pieces, _ = self._tagged_pieces(
            cfb.intervals(minimum, maximum, classes=_BLOCK_CLASSES),
            cfb.intervals(minimum, maximum, classes=_MEMORY_DATA_CLASSES),
            nbits,
        )
        with self._cfb_feature_maps_lock:
            long_pieces = [piece for piece in self._long_objects.irange(first, maximum) if piece[2]]
        if long_pieces:
            pieces = TaggedIntervalMap.coalesce(pieces + long_pieces, nbits)
        self._lazy_lod_cache = (key, self._cfb_revision, now, pieces)
        return pieces

    def _rebuild_cfb_feature_maps(self) -> None:
        """
        Rebuild the feature maps from the CFB. The old feature maps of the same CFB stay in use until the rebuild
        completes. A background thread completes a rebuild that takes longer than `REBUILD_SYNC_BUDGET`.
        """
        cfb = self.instance.cfb.am_obj
        with self._cfb_feature_maps_lock:
            self._rebuild_id += 1
            rebuild_id = self._rebuild_id
            self._cfb_revision += 1
            if cfb is not self._feature_maps_cfb:
                self._clear_cfb_feature_maps()
                self._feature_maps_cfb = cfb
            self._rebuild_backlog = None if cfb is None else []
        if cfb is None:
            return

        steps = self._rebuild_steps(cfb, rebuild_id)
        deadline = time.monotonic() + self.REBUILD_SYNC_BUDGET
        for _ in steps:
            if time.monotonic() >= deadline:
                self._rebuild_thread = start_daemon_thread(
                    self._finish_rebuild, "Rebuilding the feature map", args=(steps,)
                )
                return

    def _finish_rebuild(self, steps: Iterator[None]) -> None:
        for _ in steps:
            if not self._rebuild_urgent:
                # Each step starts when the GUI thread is between two event handlers
                gui_thread_schedule(bool, timeout=self.REBUILD_GUI_WAIT)
        gui_thread_schedule_async(self.update)

    def wait_for_rebuild(self) -> None:
        """
        Block until the background thread has completed the current feature map rebuild.
        """
        thread = self._rebuild_thread
        if thread is not None:
            self._rebuild_urgent = True
            thread.join()
            self._rebuild_urgent = False

    def _rebuild_windows(self, cfb: CFBlanket) -> Iterator[tuple[int, int]]:
        """
        Split the regions of the CFB into disjoint [minimum, maximum] address ranges of at most `REBUILD_WINDOW` bytes.
        """
        next_addr = 0
        for region in sorted(cfb.regions, key=lambda mr: mr.addr):
            start = max(region.addr, next_addr)
            end = region.addr + region.size
            while start < end:
                stop = min(start + self.REBUILD_WINDOW, end)
                yield start, stop - 1
                start = stop
            next_addr = max(next_addr, end)

    def _rebuild_steps(self, cfb: CFBlanket, rebuild_id: int) -> Iterator[None]:
        """
        Build new feature maps from the CFB, one address range per step, and replace the current feature maps with
        them in the last step. A newer rebuild cancels this one.
        """
        maps = [TaggedIntervalMap(nbits) for nbits in self._nbits_per_lod[: self._first_lazy_lod]]
        long_objects_map = TaggedIntervalMap()
        nbits = maps[-1].nbits
        for minimum, maximum in self._rebuild_windows(cfb):
            if rebuild_id != self._rebuild_id:
                return
            pieces, long_objects = self._tagged_pieces(
                cfb.intervals(minimum, maximum, classes=_BLOCK_CLASSES),
                cfb.intervals(minimum, maximum, classes=_MEMORY_DATA_CLASSES),
                nbits,
            )
            self._add_pieces(maps, long_objects_map, pieces, long_objects)
            yield
        with self._cfb_feature_maps_lock:
            if rebuild_id != self._rebuild_id:
                return
            if self._rebuild_backlog is not None:
                for pieces, long_objects in self._rebuild_backlog:
                    self._add_pieces(maps, long_objects_map, pieces, long_objects)
            self._rebuild_backlog = None
            self._cfb_feature_maps = maps
            self._long_objects = long_objects_map
            self._cfb_revision += 1

    def _find_first_overlapping_region(self, mr: MemoryRegion) -> MemoryRegion | None:
        """
        Find the first region in self._addr_to_region that `mr` overlaps, if any.
        """
        start_idx = max(0, self._addr_to_region.bisect_left(mr.addr) - 1)
        for e_addr in self._addr_to_region.islice(start_idx):
            e_mr = self._addr_to_region[e_addr]
            if (e_mr.addr + e_mr.size) <= mr.addr:
                continue
            if e_mr.addr < (mr.addr + mr.size):
                return e_mr
        return None

    def _layout_regions(self) -> None:
        """
        Calculate displayed memory region positions and sizes.
        """
        self._addr_to_region.clear()
        self._position_to_region.clear()
        self._region_to_position.clear()
        self._region_to_width.clear()

        if self.instance.cfb.am_none:
            return

        # Add regions from largest to smallest
        for new_mr in sorted(self.instance.cfb.regions, key=lambda mr: mr.size, reverse=True):
            mr = self._find_first_overlapping_region(new_mr)
            if mr is not None:
                log.debug("Skipping CFB region %s, which overlaps %s", new_mr, mr)
                continue
            self._addr_to_region[new_mr.addr] = new_mr

        # Determine total displayed byte count
        rem_bytes = 0
        region_to_size = {}
        for mr in self._addr_to_region.values():
            size = mr.size if self._should_show_region_to_scale(mr) else 80
            region_to_size[mr] = size
            rem_bytes += size

        # Determine region widths in scene units
        rem_width = self.width
        for mr in self._addr_to_region.values():
            width = max(round(region_to_size[mr] * rem_width / rem_bytes), 1)
            self._region_to_width[mr] = width
            rem_bytes -= region_to_size[mr]
            rem_width -= width

        # Determine region position in scene units
        position = 0
        for mr in self._addr_to_region.values():
            self._region_to_position[mr] = position
            self._position_to_region[position] = mr
            position += self._region_to_width[mr]

    @staticmethod
    def _should_show_region_to_scale(mr: MemoryRegion) -> bool:
        return not isinstance(mr.object, cle.ExternObject | cle.TLSObject | cle.KernelObject)

    def _get_region_at_addr(self, addr: int) -> MemoryRegion | None:
        start_idx = max(0, self._addr_to_region.bisect_left(addr) - 1)
        for mr_addr in self._addr_to_region.islice(start_idx):
            mr = self._addr_to_region[mr_addr]
            if mr.addr + mr.size < addr:
                continue
            if mr.addr > addr:
                break
            return mr
        return None

    def _get_position_at_addr(self, addr: int) -> float | None:
        mr = self._get_region_at_addr(addr)
        if mr is None or mr.size == 0:
            return None
        mr_pos = self._region_to_position[mr]
        mr_width = self._region_to_width[mr]
        offset = addr - mr.addr
        assert offset >= 0
        return mr_pos + mr_width * offset / mr.size

    def _floor_position_to_nearest_region(self, pos: float) -> MemoryRegion | None:
        try:
            pos = next(self._position_to_region.irange(maximum=pos, reverse=True))
            return self._position_to_region[pos]
        except StopIteration:
            return None

    def _get_addr_at_position(self, pos: float) -> int | None:
        mr = self._floor_position_to_nearest_region(pos)
        if mr is None:
            return None
        pos -= self._region_to_position[mr]
        width = self._region_to_width[mr]
        if width < 1:
            return mr.addr
        return mr.addr + int(pos / width * mr.size)

    def _get_region_display_rect(self, mr: MemoryRegion) -> QRectF:
        x = self._region_to_position[mr]
        width = self._region_to_width[mr]
        return QRectF(x, 0, width, self._height)

    def paint(self, painter, option, _) -> None:
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(Qt.GlobalColor.green if log.level == logging.DEBUG else Conf.feature_map_unknown_color)
        painter.drawRect(option.exposedRect)

        if not len(self._position_to_region):
            return  # Nothing to draw

        pos_l = max(0, option.exposedRect.left())
        min_visible_addr = self._get_addr_at_position(pos_l)
        if min_visible_addr is None:
            min_visible_addr = 0

        pos_r = max(0, option.exposedRect.right())
        max_visible_addr = self._get_addr_at_position(pos_r)
        if max_visible_addr is None:
            return

        log.debug(
            "paint event: %dpx-%dpx of %dpx [%#x - %#x]",
            option.exposedRect.left(),
            option.exposedRect.right(),
            self._width,
            min_visible_addr,
            max_visible_addr,
        )

        item_count = 0
        skipped_item_count = 0
        prev_tags = None
        region_delim_xcoords = []

        # Iterate over visible regions
        start_idx = max(0, self._position_to_region.bisect_left(pos_l) - 1)
        for pos in self._position_to_region.islice(start_idx):
            mr = self._position_to_region[pos]
            if (mr.addr + mr.size) < min_visible_addr:
                continue
            if mr.addr > max_visible_addr:
                break

            # Clip region to visible addresses
            min_obj_addr = max(min_visible_addr, mr.addr)
            max_obj_addr = min(max_visible_addr, mr.addr + mr.size - 1)
            log.debug("Painting region %s clipped to %#x-%#x", mr, min_obj_addr, max_obj_addr)

            mr_rect = self._get_region_display_rect(mr)
            region_delim_xcoords.append(mr_rect.left())

            # Pick appropriate level of detail for the region
            lod = len(self._nbits_per_lod) - 1  # Max LOD
            bytes_per_pixel = int(mr.size / mr_rect.width())
            for idx, bits_per_bin in enumerate(self._nbits_per_lod):
                bytes_per_bin = 1 << bits_per_bin
                if bytes_per_pixel * 3 >= bytes_per_bin:
                    lod = idx
                    break

            # Iterate over visible items in the region
            item_count_in_region = 0

            if lod >= self._first_lazy_lod:
                to_draw = self._lazy_lod_pieces(lod, min_obj_addr, max_obj_addr)
            else:
                with self._cfb_feature_maps_lock:
                    to_draw = list(self._cfb_feature_maps[lod].irange(min_obj_addr, max_obj_addr))

            for addr, size, tags in to_draw:
                if not size or not tags:
                    continue

                log.debug("Painting item at %#x, size %#x", addr, size)

                # Clip to memory region bounds
                if addr < min_obj_addr:
                    delta = min_obj_addr - addr
                    addr += delta
                    size -= delta

                end_addr = addr + size - 1
                if end_addr > max_obj_addr:
                    delta = end_addr - max_obj_addr
                    size -= delta

                if prev_tags != tags:
                    painter.setBrush(self._feature_palette[tags])
                    prev_tags = tags

                x = mr_rect.x() + (addr - mr.addr) / mr.size * mr_rect.width()
                width = size / mr.size * mr_rect.width()

                r = QRectF(x, 0, width, mr_rect.height())
                painter.drawRect(r)

                log.debug("Painted %#x, %x, %d at %s", addr, size, tags, r)
                item_count_in_region += 1
                item_count += 1

            log.debug(
                "Painted %d items in region %s at position %f width %f BPP = %d at LOD = %s",
                item_count_in_region,
                mr,
                mr_rect.x(),
                mr_rect.width(),
                bytes_per_pixel,
                lod,
            )
        log.debug("Painted %d items in total, skipped %d", item_count, skipped_item_count)

        pen = QPen(Conf.feature_map_delimiter_color)
        pen.setWidthF(1.0)
        painter.setPen(pen)
        for x in region_delim_xcoords:
            log.debug("Drawing delimiter at %f", x)
            painter.drawLine(x, 0, x, self._height)

    def _create_cursor_items(self, **_) -> None:
        self._remove_cursor_items()

        line_width = 3
        half_line_width = line_width / 2
        line_height = self._height // 2
        head_width = 4
        half_head_width = head_width / 2
        head_height = 4
        half_width = half_line_width + half_head_width

        #   6 0
        #   | |
        # 4-5 1-2
        #  -   -
        #    3
        arrow = QPolygonF()
        arrow.append(QPointF(0 + half_line_width, 0))
        arrow.append(QPointF(0 + half_line_width, line_height))
        arrow.append(QPointF(0 + half_line_width + half_head_width, line_height))
        arrow.append(QPointF(0, line_height + head_height))
        arrow.append(QPointF(0 - half_line_width - half_head_width, line_height))
        arrow.append(QPointF(0 - half_line_width, line_height))
        arrow.append(QPointF(0 - half_line_width, 0))
        arrow.translate(half_width, 0)

        pen = Qt.PenStyle.NoPen
        brush = QBrush(Qt.GlobalColor.yellow)

        for addr in self._cursor_addrs:
            pos = self._get_position_at_addr(addr)
            if pos is None:
                continue

            item = QGraphicsPolygonItem(arrow, parent=self)
            item.setCacheMode(QGraphicsItem.CacheMode.ItemCoordinateCache)
            item.setPen(pen)
            item.setBrush(brush)
            item.setZValue(self.ZVALUE_CURSOR)
            item.setX(pos - half_width)
            self._cursor_items.append(item)

    def _remove_cursor_items(self) -> None:
        scene = self.scene()
        for item in self._cursor_items:
            scene.removeItem(item)
        self._cursor_items.clear()

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self.select_at_position(event.pos().x())
            self._pressed = True

    def mouseReleaseEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self._pressed = False

    def mouseMoveEvent(self, event) -> None:
        x = event.pos().x()
        if self._pressed:
            self.select_at_position(x)
        self._handle_hover_at_position(x)

    def select_at_position(self, pos: float) -> None:
        addr = self._get_addr_at_position(pos)
        if addr is not None:
            self.addr.am_obj = addr
            self.addr.am_event()

    def hoverEnterEvent(self, event) -> None:
        self._handle_hover_at_position(event.pos().x())

    def hoverMoveEvent(self, event) -> None:
        self._handle_hover_at_position(event.pos().x())

    def hoverLeaveEvent(self, _) -> None:
        self._clear_hover_region()

    def _clear_hover_region(self) -> None:
        self._remove_hover_item()
        self._hover_region = None

    def _handle_hover_at_position(self, pos: float) -> None:
        hovered_region = self._floor_position_to_nearest_region(pos)

        if hovered_region is None:
            self._remove_hover_item()
            self.setToolTip("")
            return

        # Generate tooltip text for item under cursor
        new_tooltip = ""
        try:
            addr = self._get_addr_at_position(pos)
            if addr is None:
                return
            item = self.instance.cfb.floor_item(addr)
            if item is not None:
                _, item = item
                new_tooltip = f"{str(item)} in {str(hovered_region)}"
        except KeyError:
            pass
        self.setToolTip(new_tooltip)

        # Update hover region indicator
        if hovered_region is not self._hover_region:
            self._remove_hover_item()
            self._hover_region = hovered_region
            self._create_hover_item()

    def _create_hover_item(self) -> None:
        self._remove_hover_item()
        hovered_region = self._hover_region
        if hovered_region is None:
            return

        pw = 1.0
        hpw = pw / 2
        pen = QPen(Qt.GlobalColor.red)
        pen.setWidthF(pw)
        r = self._get_region_display_rect(hovered_region)
        r = r.marginsRemoved(QMarginsF(pw, hpw, pw, hpw))
        item = QGraphicsRectItem(r, parent=self)
        item.setPen(pen)
        item.setZValue(self.ZVALUE_HOVER)
        self._hover_region_item = item
        log.debug("Created hover item")

    def _remove_hover_item(self) -> None:
        if self._hover_region_item:
            self.scene().removeItem(self._hover_region_item)
            self._hover_region_item = None
            log.debug("Removed hover item")


class QFeatureMapView(QGraphicsView):
    """
    Main view for feature map scene.
    """

    def __init__(self, instance: Instance, parent=None) -> None:
        super().__init__(parent)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        self._scene = QGraphicsScene(parent=self)
        self.setScene(self._scene)

        self._feature_map_item: FeatureMapItem = FeatureMapItem(instance)
        self._scale: float = 1.0
        self._base_width: int = 0
        self._scene.addItem(self._feature_map_item)
        self._orientation: str = "horizontal"

        self.setBackgroundBrush(Conf.palette_base)
        self.setResizeAnchor(QGraphicsView.ViewportAnchor.NoAnchor)
        self.setTransformationAnchor(QGraphicsView.ViewportAnchor.NoAnchor)
        self.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
        self._update_feature_map_item_size()

    def minimumSize(self):  # pylint:disable=no-self-use
        return QSize(10, 10)

    def minimumSizeHint(self):  # pylint:disable=no-self-use
        return QSize(10, 10)

    def sizeHint(self):  # pylint:disable=no-self-use
        return QSize(10, 10)

    def wheelEvent(self, event) -> None:
        """
        Handle wheel events to scale and translate the feature map.
        """
        if event.modifiers() & Qt.KeyboardModifier.ControlModifier == Qt.KeyboardModifier.ControlModifier:
            self.adjust_viewport_scale(
                1.25 if event.angleDelta().y() > 0 else 1 / 1.25,
                QPoint(int(event.position().x()), int(event.position().y())),
            )
        else:
            if self._scale > 1.0:
                self.translate(100 * (-1 if event.angleDelta().y() < 0 else 1), 0)
            super().wheelEvent(event)

    def resizeEvent(self, event):
        """
        Handle view resize events, updating the feature map size accordingly.
        """
        self._update_feature_map_item_size()
        return super().resizeEvent(event)

    def adjust_viewport_scale(self, scale: float | None = None, point: QPoint | None = None) -> None:
        """
        Adjust viewport scale factor.
        """
        if point is None:
            point = QPoint(0, 0)
        point_rel = self.mapToScene(point).x() / self._feature_map_item.width

        if scale is None:
            self._scale = 1.0
        else:
            self._scale *= scale
            self._scale = min(max(1.0, self._scale), 1000.0)
            if self._scale < 1.25:
                self._scale = 1.0

        self._update_feature_map_item_size()
        self.translate(self.mapToScene(point).x() - point_rel * self._feature_map_item.width, 0)

    def keyPressEvent(self, event) -> None:
        """
        Handle key events.
        """
        if event.modifiers() & Qt.KeyboardModifier.ControlModifier == Qt.KeyboardModifier.ControlModifier:
            if event.key() == Qt.Key.Key_0:
                self.adjust_viewport_scale()
                event.accept()
                return
            elif event.key() == Qt.Key.Key_Equal:
                self.adjust_viewport_scale(1.25)
                event.accept()
                return
            elif event.key() == Qt.Key.Key_Minus:
                self.adjust_viewport_scale(1 / 1.25)
                event.accept()
                return
        super().keyPressEvent(event)

    def changeEvent(self, event: QEvent) -> None:
        """
        Redraw on color scheme update.
        """
        if event.type() == QEvent.Type.StyleChange:
            self.setBackgroundBrush(Conf.palette_base)
            self._feature_map_item._refresh_palette()
            self._feature_map_item.refresh()

    def _update_feature_map_item_size(self) -> None:
        """
        Resize feature map.
        """
        rotation = 0
        vg = self.viewport().geometry()

        if vg.width() > vg.height():
            if self._orientation != "horizontal":
                rotation = -90
            self._orientation = "horizontal"
            w, h = vg.width(), vg.height()
        else:
            if self._orientation != "vertical":
                rotation = 90
            self._orientation = "vertical"
            w, h = vg.height(), vg.width()

        changed = False
        new_width = int(self._base_width * self._scale)
        point_rel = self.mapToScene(QPoint(0, 0)).x() / self._feature_map_item.width

        if self._scale <= 1.0 or new_width < w:
            self._base_width = w
            self._scale = 1.0
            new_width = w

        if new_width != self._feature_map_item.width:
            self._feature_map_item.width = max(new_width, 1)
            changed = True

        new_height = h
        if new_height != self._feature_map_item.height:
            self._feature_map_item.height = max(new_height, 1)
            changed = True

        if changed:
            self._feature_map_item.refresh()
            self.setSceneRect(self._scene.itemsBoundingRect())

        if rotation:
            self.rotate(rotation)
            self.translate(self.mapToScene(QPoint(0, 0)).x() - point_rel * self._feature_map_item.width, 0)


class QFeatureMap(QWidget):
    """
    Byte-level map of the memory space.
    """

    def __init__(self, instance: Instance, parent=None) -> None:
        super().__init__(parent)
        self.instance = instance
        self._init_widgets()

    @staticmethod
    def sizeHint():
        return QSize(10, 10)

    @staticmethod
    def minimumSizeHint():
        return QSize(10, 10)

    #
    # Private methods
    #

    def _init_widgets(self) -> None:
        self.view = QFeatureMapView(self.instance, self)
        self.view.setContentsMargins(0, 0, 0, 0)
        layout = QHBoxLayout()
        layout.addWidget(self.view)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        self.setLayout(layout)
        self.addr = self.view._feature_map_item.addr

    def set_cursor_addrs(self, cursor_addrs) -> None:
        self.view._feature_map_item.set_cursor_addrs(cursor_addrs)
