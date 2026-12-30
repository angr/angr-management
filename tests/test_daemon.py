# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import unittest
from unittest.mock import patch

from angrmanagement.daemon import server


class TestDaemon(unittest.TestCase):
    def test_open_never_passes_the_path_as_an_option(self):
        with patch.object(server.subprocess, "Popen") as popen:
            server.ManagementService().exposed_open("--script=/tmp/evil.py")

        argv = popen.call_args.args[0]
        assert argv[-2:] == ["--", "--script=/tmp/evil.py"]
        assert not popen.call_args.kwargs.get("shell", False)

    def test_daemon_only_listens_on_localhost(self):
        with (
            patch.object(server, "SingleInstance"),
            patch("angrmanagement.plugins.PluginManager"),
            patch.object(server.threading, "Thread"),
            patch.object(server.ThreadedServer, "start", autospec=True) as start,
        ):
            server.start_daemon(port=0)

        daemon = start.call_args.args[0]
        try:
            assert daemon.listener.getsockname()[0] == "127.0.0.1"
        finally:
            daemon.close()


if __name__ == "__main__":
    unittest.main()
