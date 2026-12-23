# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import time
import unittest
from typing import TYPE_CHECKING

from common import AngrManagementTestCase
from PySide6.QtCore import QEventLoop, QTimer
from PySide6.QtWidgets import QApplication

from angrmanagement.data.jobs.job import Job
from angrmanagement.logic.jobmanager import JobManager

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from angrmanagement.logic.jobmanager import JobContext


class RecordingJob(Job):
    """A job that logs its name when it runs."""

    def __init__(self, name: str, log: list[str], on_finish: Callable | None = None) -> None:
        super().__init__(name, on_finish=on_finish)
        self.log = log

    def run(self, ctx: JobContext) -> None:
        self.log.append(f"run {self.name}")


class TestJobFinishHandlers(AngrManagementTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.log: list[str] = []
        self.job_manager = self.main.workspace.job_manager

    def wait_for(self, entry: str, timeout: float = 5.0) -> None:
        deadline = time.monotonic() + timeout
        while entry not in self.log:
            assert time.monotonic() < deadline, self.log
            QApplication.processEvents()
            time.sleep(0.001)

    def test_next_job_starts_after_finish_handler(self):
        def on_finish(_) -> None:
            time.sleep(0.2)
            self.log.append("finish a")

        self.job_manager.add_job(RecordingJob("a", self.log, on_finish=on_finish))
        self.job_manager.add_job(RecordingJob("b", self.log))
        self.job_manager.join_all_jobs()
        assert self.log == ["run a", "finish a", "run b"]

    def test_finish_handler_runs_in_steps(self):
        finished: list[str] = []
        self.job_manager.job_finished.connect(lambda job: finished.append(job.name))

        def on_finish(_) -> Iterator[None]:
            QTimer.singleShot(0, lambda: self.log.append("other event"))
            self.log.append("step 1")
            yield
            assert job_a in self.job_manager.jobs
            assert finished == []
            time.sleep(0.2)
            self.log.append("step 2")
            yield
            self.log.append("step 3")

        job_a = RecordingJob("a", self.log, on_finish=on_finish)
        self.job_manager.add_job(job_a)
        self.job_manager.add_job(RecordingJob("b", self.log))
        self.job_manager.join_all_jobs()
        assert self.log == ["run a", "step 1", "other event", "step 2", "step 3", "run b"]
        assert finished == ["a", "b"]

    def test_failed_finish_handler_does_not_stall_the_queue(self):
        def on_finish(_) -> None:
            self.log.append("finish a")
            raise RuntimeError("this finish handler always fails")

        def on_finish_in_steps(_) -> Iterator[None]:
            yield
            self.log.append("finish b")
            raise RuntimeError("this finish handler always fails")

        self.job_manager.add_job(RecordingJob("a", self.log, on_finish=on_finish))
        self.job_manager.add_job(RecordingJob("b", self.log, on_finish=on_finish_in_steps))
        self.job_manager.add_job(RecordingJob("c", self.log))
        self.wait_for("run c")
        assert self.log == ["run a", "finish a", "run b", "finish b", "run c"]

    def test_finish_handler_in_nested_event_loop_does_not_stall_the_queue(self):
        def on_finish(_) -> None:
            # Simulate a modal dialog with a nested event loop
            loop = QEventLoop()
            timer = QTimer()
            timer.timeout.connect(lambda: loop.quit() if "run b" in self.log or time.monotonic() > deadline else None)
            timer.start(5)
            deadline = time.monotonic() + 4.0
            loop.exec()
            self.log.append("finish a")

        self.job_manager.add_job(RecordingJob("a", self.log, on_finish=on_finish))
        self.job_manager.add_job(RecordingJob("b", self.log))
        self.job_manager.join_all_jobs()
        assert self.log == ["run a", "run b", "finish a"]

    def test_quit_does_not_wait_for_finish_handler(self):
        job_manager = JobManager(self.main.workspace)

        def on_finish(_) -> None:
            self.log.append("finish a")
            job_manager.quit()
            self.log.append("quit")

        job_manager.add_job(RecordingJob("a", self.log, on_finish=on_finish))
        self.wait_for("quit")
        assert self.log == ["run a", "finish a", "quit"]

    def test_quit_does_not_start_queued_jobs(self):
        job_manager = JobManager(self.main.workspace)

        def on_finish(_) -> None:
            job_manager.quit()
            self.log.append("quit")

        job_manager.add_job(RecordingJob("a", self.log, on_finish=on_finish))
        job_manager.add_job(RecordingJob("b", self.log))
        self.wait_for("quit")
        assert self.log == ["run a", "quit"]


if __name__ == "__main__":
    unittest.main()
