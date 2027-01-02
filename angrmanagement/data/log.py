from __future__ import annotations

import atexit
import logging
import weakref
from datetime import datetime
from logging.handlers import QueueHandler, QueueListener
from multiprocessing import Queue
from typing import TYPE_CHECKING

from angr.utils.mp import Initializer

from angrmanagement.config import Conf

if TYPE_CHECKING:
    from angrmanagement.data.instance import Instance


class LogTimeStamp:
    """
    A Log timestamp with formatting
    """

    def __init__(self, unix_timestamp: int) -> None:
        """
        :param unix_time: The unix time the timestamp represents
        """
        self._ts = datetime.fromtimestamp(unix_timestamp)
        self._cache_key: str | None = None
        self._cache_str: str | None = None

    def __str__(self) -> str:
        """
        Return the timestamp as a formatted string
        """
        if Conf.log_timestamp_format != self._cache_key:
            self._cache_key = Conf.log_timestamp_format
            self._cache_str = self._ts.strftime(Conf.log_timestamp_format)
        return self._cache_str


class LogRecord:
    """
    Stores a log record.
    """

    __slots__ = (
        "level",
        "created",
        "source",
        "content",
    )

    def __init__(self, level, unix_timestamp, source, content) -> None:
        self.created = unix_timestamp
        self.level = level
        self.source = source
        self.content = content

    @property
    def timestamp(self) -> LogTimeStamp:
        return LogTimeStamp(self.created)


class LogDumpHandler(logging.Handler):
    """
    Dumps log messages into every live instance. Instances are referenced weakly so that logging does not keep them
    alive.
    """

    def __init__(self, level=logging.NOTSET) -> None:
        super().__init__(level=level)
        self._instances: list[weakref.ref[Instance]] = []

    def add_instance(self, instance: Instance) -> None:
        # Replace the list instead of mutating it: emit() iterates it on the listener thread
        self._instances = [ref for ref in self._instances if ref() is not None] + [weakref.ref(instance)]

    def emit(self, record: logging.LogRecord) -> None:
        log_record = LogRecord(record.levelno, record.created, record.name, self.format(record))
        for ref in self._instances:
            instance = ref()
            if instance is not None:
                instance.log.append(log_record)
                instance.log.am_event(log_record=log_record)


class AMQueueHandler(QueueHandler):
    """
    A logging QueueHandler that is of a different type than the default QueueHandler
    This allows checking isinstance to ensure the handler is what we desired
    """


def install_queue_handler(queue: Queue) -> None:
    """
    Install a queue handler using the given queue
    This function should work for both fork and spawn modes of multiprocessing
    Fork modes may already have the parent logger installed, spawn may not
    """
    if not any(isinstance(i, AMQueueHandler) for i in logging.root.handlers):
        logging.root.handlers.insert(0, AMQueueHandler(queue))


_dump_handler: LogDumpHandler | None = None


def _start_listener() -> LogDumpHandler:
    """
    Sets up forwarding from this and other processes to a new LogDumpHandler
    """
    queue = Queue()
    # Install queue handlers to the current process and all future subprocesses
    Initializer.get().register(install_queue_handler, queue)
    install_queue_handler(queue)
    # Install a listener which forwards log records to the LogDumpHandler
    handler = LogDumpHandler()
    listener = QueueListener(queue, handler)
    atexit.register(listener.stop)
    listener.start()
    return handler


def initialize(instance: Instance) -> None:
    """
    Forwards log records to the given instance. The listener is shared by all instances and started on first use.
    """
    global _dump_handler  # pylint:disable=global-statement
    if _dump_handler is None:
        _dump_handler = _start_listener()
    _dump_handler.add_instance(instance)
