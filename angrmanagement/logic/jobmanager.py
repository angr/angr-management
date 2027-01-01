from __future__ import annotations

import logging
import sys
import threading
import time
from typing import TYPE_CHECKING

from PySide6.QtCore import QObject, QThread, QTimer, Signal, Slot
from PySide6.QtWidgets import QApplication

from angrmanagement.data.jobs.job import Job, JobState
from angrmanagement.logic.threads import gui_thread_schedule_async

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from angrmanagement.ui.workspace import Workspace


log = logging.getLogger(__name__)


class JobCancelled(BaseException):
    """Raised when a job is cancelled."""


class JobContext:
    """Passed to each job to allow it to report progress."""

    _job: Job
    _job_worker: Worker
    _last_reported_timestamp: float
    _last_reported_percentage: float
    _last_text: str

    def __init__(self, worker: Worker, job: Job):
        self._job_worker = worker
        self._job = job
        self._last_reported_timestamp = 0.0
        self._last_reported_percentage = 0.0
        self._last_text = ""

    def set_progress(self, percentage: float, text: str = "", ignore_cancel: bool = False) -> None:
        if self._job.state == JobState.CANCELLED and not ignore_cancel:
            raise JobCancelled

        self._job.progress_percentage = percentage

        percentage_delta = percentage - self._last_reported_percentage
        time_delta = time.time() - self._last_reported_timestamp

        if (percentage_delta > 0.02 or self._last_text != text) and time_delta >= 0.1 or percentage_delta >= 1.0:
            self._last_reported_percentage = percentage
            self._last_reported_timestamp = time.time()
            self._job_worker.job_progressed.emit(self._job, percentage, text)


class Worker(QObject):
    """Executes jobs."""

    job_starting = Signal(Job)
    job_progressed = Signal(Job, float, str)
    job_exception = Signal(Job, BaseException)
    job_finished = Signal(Job)

    def __init__(self, job_manager: JobManager):
        super().__init__()
        self.job_manager = job_manager
        # Cleared when a job finishes. Set to allow the worker to start the next job.
        self._finish_handled = threading.Event()
        self._finish_handled.set()
        self._stopping = False

    def allow_next_job(self) -> None:
        self._finish_handled.set()

    def stop_waiting(self) -> None:
        self._stopping = True
        self._finish_handled.set()

    def _wait_for_finish_handler(self) -> None:
        """
        Wait until the GUI thread has run the finish handler of the last job. We do not wait for finish handlers in
        nested event loops, such as modal dialogs, to avoid blocking the next job.
        """
        while not self._finish_handled.wait(0.05):
            if self._stopping:
                return
            gui_thread_schedule_async(self.job_manager.release_worker_from_nested_finish_handler)

    @Slot(Job)
    def execute_job(self, job: Job) -> None:
        # We do not start queued jobs when quitting because the GUI thread is waiting for the worker
        if self._stopping or job.state != JobState.PENDING:
            return

        self.job_starting.emit(job)

        finished = False
        try:
            job.state = JobState.RUNNING
            job.start_at = time.time()
            log.info('Job "%s" started', job.name)
            ctx = JobContext(self, job)
            ctx.set_progress(0.0)
            job.start(ctx)
            duration = time.time() - job.start_at
            log.info('Job "%s" completed after %.2f seconds', job.name, duration)

            if job.state == JobState.RUNNING:
                job.state = JobState.FINISHED
                ctx.set_progress(100.0)
            self._finish_handled.clear()
            self.job_finished.emit(job)
            finished = True

        except JobCancelled as e:
            log.exception("Job successfully cancelled")
            self.job_exception.emit(job, e)

        except Exception as e:  # pylint: disable=broad-except
            log.exception('Exception while running job "%s":', job.name)
            job.state = JobState.FAILED
            self.job_exception.emit(job, e)

        if finished:
            self._wait_for_finish_handler()


class JobManager(QObject):
    """Manages job execution in a worker thread."""

    workspace: Workspace
    jobs: list[Job]
    job_worker_exception_callback: Callable[[Job, BaseException], None] | None

    job_added = Signal(Job)
    job_starting = Signal(Job)
    job_progressed = Signal(Job, float, str)
    job_exception = Signal(Job, BaseException)
    job_finished = Signal(Job)

    _worker_thread: QThread
    _worker: Worker

    def __init__(self, workspace: Workspace):
        super().__init__()

        self.workspace = workspace
        self.jobs = []
        self._current_job: Job | None = None
        self.job_worker_exception_callback = None
        # The number of finish handler steps that are running on the GUI thread
        self._running_finish_steps = 0

        self._worker_thread = QThread()
        self._worker = Worker(self)
        self._worker.moveToThread(self._worker_thread)
        self._worker.job_starting.connect(self._on_job_starting)
        self._worker.job_progressed.connect(self._on_job_progress)
        self._worker.job_exception.connect(self._on_job_exception)
        self._worker.job_finished.connect(self._on_job_finished)
        self.job_added.connect(self._worker.execute_job)
        self._worker_thread.start()

    def quit(self):
        self._worker.stop_waiting()
        self._worker_thread.quit()
        self._worker_thread.wait()

    def add_job(self, job: Job) -> None:
        self.jobs.append(job)
        self.job_added.emit(job)

    @staticmethod
    def cancel_job(job: Job) -> None:
        """
        Cancel a job.
        """
        job.state = JobState.CANCELLED

    def interrupt_current_job(self) -> None:
        """Notify the current running job that the user requested an interrupt. The job may ignore it."""
        if self._current_job:
            self._current_job.state = JobState.CANCELLED

    def join_all_jobs(self, wait_period: float = 0.05) -> None:
        """
        Wait until self.jobs has stayed empty for `wait_period` seconds.

        One job may add another upon completion, so an empty list alone does not mean done; events keep
        being processed meanwhile so such follow-up jobs get queued. The exit checks the list at that
        instant, not only the clock: a worker holding the GIL can delay this thread past any deadline.
        """
        empty_since: float | None = None
        while True:
            QApplication.processEvents()
            now = time.monotonic()
            if self.jobs:
                empty_since = None
            elif empty_since is None:
                # We start the wait period here because the last job may have posted events that are not processed yet
                empty_since = now
            elif now - empty_since > wait_period:
                return
            time.sleep(0.001)

    def _on_job_starting(self, job):
        self._current_job = job
        self.job_starting.emit(job)

    def _on_job_progress(self, job: Job, percentage: float, text: str = "") -> None:
        self.job_progressed.emit(job, percentage, text)

    def _on_job_exception(self, job, e):
        if self.job_worker_exception_callback is not None:
            self.job_worker_exception_callback(job, e)

        if job in self.jobs:
            self.jobs.remove(job)

        # Store exception for console debugging
        sys.last_traceback = e.__traceback__
        sys.last_value = e
        sys.last_type = type(e)
        sys.last_exc = e

        self._current_job = None
        self.job_exception.emit(job, e)

    def release_worker_from_nested_finish_handler(self) -> None:
        """
        Allow the worker to start the next job if a finish handler is in a nested event loop. This method must run as an
        event on the GUI thread. If a finish handler step is running when the GUI thread handles this event, the step is
        in a nested event loop.
        """
        if self._running_finish_steps > 0:
            self._worker.allow_next_job()

    def _on_job_finished(self, job):
        # Job finished handler (GUI thread only)
        self._run_finish_step(job, None)

    def _run_finish_step(self, job: Job, steps: Iterator[None] | None) -> None:
        """
        Run one step of the finish handler of a job. We run each step in its own event loop iteration so that the GUI
        thread can handle other events between two steps.

        :param steps: The remaining steps of the finish handler. None to call the finish handler.
        """
        done = False
        self._running_finish_steps += 1
        try:
            if steps is None:
                steps = job.finish()
                done = steps is None
            else:
                next(steps)
        except StopIteration:
            done = True
        except BaseException:
            self._worker.allow_next_job()
            raise
        finally:
            self._running_finish_steps -= 1

        if not done:
            QTimer.singleShot(0, lambda: self._run_finish_step(job, steps))
            return

        if job in self.jobs:
            self.jobs.remove(job)

        self._current_job = None
        self.job_finished.emit(job)
        self._worker.allow_next_job()
