from __future__ import annotations

import gc
import logging
import threading
import time
import unittest
import weakref

from common import create_qapp

from angrmanagement.data.instance import Instance


def listener_threads() -> int:
    return sum(t.name.endswith("(_monitor)") for t in threading.enumerate())


class TestInstanceLogging(unittest.TestCase):
    """Test the forwarding of log records to instances."""

    def setUp(self):
        create_qapp()

    def test_instances_share_one_listener(self):
        first = Instance()
        count = listener_threads()

        others = [Instance() for _ in range(5)]

        assert listener_threads() == count
        logging.getLogger(__name__).warning("to every instance")
        deadline = time.monotonic() + 10
        for instance in [first, *others]:
            while not any("to every instance" in r.content for r in instance.log):
                assert time.monotonic() < deadline
                time.sleep(0.01)

    def test_logging_does_not_keep_instance_alive(self):
        instance = Instance()
        ref = weakref.ref(instance)

        del instance
        gc.collect()

        assert ref() is None


if __name__ == "__main__":
    unittest.main()
