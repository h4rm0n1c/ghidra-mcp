"""A connection from a process that carries a csa job id is recognised, also through a child; others are not."""
import os
import socket
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import worker_guard

CONNECT = "import socket,sys; s=socket.create_connection(('127.0.0.1',int(sys.argv[1]))); sys.stdin.read()"
CHILD = ("import subprocess,sys,os; e=dict(os.environ); e.pop('CLI_SUBAGENTS_JOB_ID',None); "
         "sys.exit(subprocess.call([sys.executable,'-c',sys.argv[2],sys.argv[1]],env=e))")


class GuardTests(unittest.TestCase):
    def job(self, code, *extra, **env):
        clean = {k: v for k, v in os.environ.items() if k != "CLI_SUBAGENTS_JOB_ID"}
        with socket.create_server(("127.0.0.1", 0)) as server:
            port = server.getsockname()[1]
            peer = subprocess.Popen([sys.executable, "-c", code, str(port), *extra], stdin=subprocess.PIPE, env={**clean, **env})
            try:
                server.settimeout(10)
                connection, address = server.accept()
                with connection:
                    return worker_guard.job_of(address[1], port)
            finally:
                peer.communicate()

    @unittest.skipIf("CLI_SUBAGENTS_JOB_ID" in os.environ, "runs inside a csa job")
    def test_a_plain_process_is_not_a_worker(self):
        self.assertIsNone(self.job(CONNECT))

    def test_a_worker_is_recognised(self):
        self.assertEqual("20260101-000000-abcdef", self.job(CONNECT, CLI_SUBAGENTS_JOB_ID="20260101-000000-abcdef"))

    def test_a_child_that_dropped_the_mark_is_recognised_by_its_parent(self):
        self.assertEqual("j1", self.job(CHILD, CONNECT, CLI_SUBAGENTS_JOB_ID="j1"))

    def test_an_unknown_connection_is_let_through(self):
        self.assertIsNone(worker_guard.job_of(1, 1))

    def test_the_refusal_names_the_configured_read_only_port(self):
        with mock.patch.dict(os.environ, {"GHIDRA_RO_BRIDGE_PORT": "9999"}):
            self.assertIn("http://127.0.0.1:9999/mcp", worker_guard.refusal("j1"))
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIn("http://127.0.0.1:8091/mcp", worker_guard.refusal("j1"))


if __name__ == "__main__":
    unittest.main()
