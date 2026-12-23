# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

from common import AngrManagementTestCase

from angrmanagement.data.jobs.job import Job
from angrmanagement.logic.threads import BatchedGuiCalls

if TYPE_CHECKING:
    from angrmanagement.logic.jobmanager import JobContext


class BatchedCallsJob(Job):
    """A job that reports items to the GUI thread in batches."""

    def __init__(self, calls: BatchedGuiCalls[int], count: int) -> None:
        super().__init__("Batched calls")
        self.calls = calls
        self.count = count

    def run(self, ctx: JobContext) -> None:
        for i in range(self.count):
            self.calls.add(i)
        self.calls.flush()


class TestBatchedGuiCalls(AngrManagementTestCase):
    def test_items_are_delivered_in_order_with_few_events(self):
        received: list[int] = []
        calls = BatchedGuiCalls(received.append, interval=0.05)
        events: list[int] = []
        deliver = calls._deliver

        def counting_deliver() -> None:
            events.append(len(received))
            deliver()

        calls._deliver = counting_deliver
        job_finished: list[int] = []
        job = BatchedCallsJob(calls, 20000)
        job._on_finish = lambda _: job_finished.append(len(received))
        self.main.workspace.job_manager.add_job(job)
        self.main.workspace.job_manager.join_all_jobs()
        assert received == list(range(20000))
        assert len(events) < 100
        # every item is delivered before the job finishes
        assert job_finished == [20000]


if __name__ == "__main__":
    unittest.main()
