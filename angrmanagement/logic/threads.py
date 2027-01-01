from __future__ import annotations

import contextlib
import functools
import threading
import time
from collections import deque
from typing import TYPE_CHECKING, Any

from PySide6.QtCore import QCoreApplication, QEvent, QThread

from . import GlobalInfo

if TYPE_CHECKING:
    from collections.abc import Callable


class ExecuteCodeEvent[T](QEvent):
    """ExecuteCodeEvent represents a custom event that executes a callable on the GUI thread."""

    func: Callable[..., T]
    args: tuple[Any, ...] | None
    kwargs: dict[str, Any] | None
    event: threading.Event
    result: T | None
    exception: Exception | None
    async_: bool

    def __init__(
        self,
        func: Callable[..., T],
        args: tuple[Any, ...] | None = None,
        kwargs: dict[str, Any] | None = None,
        async_: bool = False,
    ) -> None:
        super().__init__(QEvent.Type.User)
        self.func = func
        self.args = args
        self.kwargs = kwargs
        self.event = threading.Event()
        self.result = None
        self.exception = None
        self.async_ = async_

    def execute(self) -> T:
        return self.func(*(self.args or ()), **(self.kwargs or {}))


def is_gui_thread() -> bool:
    """
    :returns: Whether the current thread is the GUI thread.
    """
    return QThread.currentThread() == GlobalInfo.gui_thread


def needs_gui_thread(f):
    @functools.wraps(f)
    def inner(*args, **kwargs):
        return gui_thread_schedule(f, args=args, kwargs=kwargs)

    return inner


def gui_thread_schedule[T](
    func: Callable[..., T],
    args: tuple[Any, ...] | None = None,
    timeout: int | None = None,
    kwargs: dict[str, Any] | None = None,
) -> T | None:
    """
    Schedules the given callable to be executed on the GUI thread. If the current thread is the GUI thread, the callable
    is executed immediately.

    :raises: Any exception raised by the callable.
    :returns: The result of the callable, or None if the callable timed out.
    """
    if is_gui_thread():
        return func(*(args or ()), **(kwargs or {}))

    event = ExecuteCodeEvent(func, args=args, kwargs=kwargs)

    try:
        QCoreApplication.postEvent(GlobalInfo.event_receiver, event)
    except RuntimeError:
        # the application is exiting and the main window has been destroyed. just let it go
        return None

    event.event.wait(timeout=timeout)  # TODO: unsafe. to be fixed later.
    if not event.event.is_set():
        # it timed out without getting scheduled to execute...
        return None

    if event.exception is not None:
        raise event.exception

    return event.result


def gui_thread_schedule_async[T](
    func: Callable[..., T], args: tuple[Any, ...] | None = None, kwargs: dict[str, Any] | None = None
) -> None:
    """
    Schedules the given callable to be executed on the GUI thread. If the current thread is the GUI thread, the callable
    is executed immediately. Otherwise, the callable is executed as an event on the GUI thread.

    :returns: None
    """
    if is_gui_thread():
        func(*(args or ()), **(kwargs or {}))
        return

    event = ExecuteCodeEvent(func, args=args, kwargs=kwargs, async_=True)

    with contextlib.suppress(RuntimeError):  # the application is exiting and the main window has been destroyed.
        QCoreApplication.postEvent(GlobalInfo.event_receiver, event)


class BatchedGuiCalls[T]:
    """
    Calls a function on the GUI thread once for each item that another thread adds. The items that are added within
    `interval` seconds share one GUI thread event.
    """

    def __init__(self, func: Callable[[T], None], interval: float = 0.1) -> None:
        self._func = func
        self._interval = interval
        self._items: deque[T] = deque()
        self._scheduled = False
        self._last_scheduled = 0.0

    def add(self, item: T) -> None:
        self._items.append(item)
        if not self._scheduled and time.monotonic() - self._last_scheduled >= self._interval:
            self.flush()

    def flush(self) -> None:
        """
        Schedule the calls for the items that are not delivered yet.
        """
        self._scheduled = True
        self._last_scheduled = time.monotonic()
        gui_thread_schedule_async(self._deliver)

    def _deliver(self) -> None:
        self._scheduled = False
        items = self._items
        while items:
            self._func(items.popleft())
