"""DecompileJobs: queued, one at a time, shared identical requests, results invalidated by writes, busy() waits.

    python3 nvdriver/tests/test_decompile_jobs.py
"""
import os
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import decompile_jobs  # noqa: E402
import test_nv_bridge_analysis  # noqa: E402

bridge = test_nv_bridge_analysis.bridge


class FakeBackend:
    """requests.get stand-in: each call blocks until released, records concurrency."""

    def __init__(self):
        self.calls, self.running, self.max_running, self.program = [], 0, 0, "aa" * 32
        self.gate = threading.Semaphore(0)
        self.lock = threading.Lock()

    def get(self, url, params=None, timeout=None):
        if url.endswith("list_programs"):       # which file is open now
            return mock.Mock(headers={"X-Ghidra-Program": self.program})
        with self.lock:
            self.calls.append(dict(params))
            self.running += 1
            self.max_running = max(self.max_running, self.running)
        self.gate.acquire()
        with self.lock:
            self.running -= 1
        resp = mock.Mock(headers={"X-Ghidra-Program": self.program})
        resp.raise_for_status = lambda: None
        resp.json = lambda: {"decompiled": "fn %s" % (params.get("name") or params.get("address"))}
        return resp


def wait_for(pred, timeout=5):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.01)
    return False


class DecompileJobsTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakeBackend()
        self.patch = mock.patch.object(decompile_jobs.requests, "get", side_effect=self.fake.get)
        self.patch.start()
        self.jobs = decompile_jobs.DecompileJobs(wait_seconds=0.3)

    def tearDown(self):
        for _ in range(16):
            self.fake.gate.release()
        # A job still queued here would call the next test's fake backend and count as a second running job.
        self.assertTrue(wait_for(lambda: self.jobs._worker is None))
        self.patch.stop()

    def test_requests_queue_with_their_own_ids_and_run_one_at_a_time(self):
        a = self.jobs.start("http://b/", {"name": "_nv1"}, 0, 0)
        b = self.jobs.start("http://b/", {"name": "_nv2"}, 0, 0)
        self.assertTrue(a["accepted"] and b["accepted"])
        self.assertNotEqual(a["job_id"], b["job_id"])
        self.assertTrue(wait_for(lambda: self.jobs.status(a["job_id"])["status"] == "running"))
        self.assertEqual(self.jobs.status(b["job_id"])["status"], "queued")
        self.assertEqual(self.jobs.status(b["job_id"])["queue_position"], 1)
        self.fake.gate.release()
        self.assertTrue(wait_for(lambda: self.jobs.status(a["job_id"])["status"] == "completed"))
        self.fake.gate.release()
        self.assertTrue(wait_for(lambda: self.jobs.status(b["job_id"])["status"] == "completed"))
        self.assertEqual(self.fake.max_running, 1)
        self.assertEqual(self.jobs.status(b["job_id"])["result"], {"decompiled": "fn _nv2", "program": "aa" * 8})

    def test_identical_request_shares_the_job_and_its_result_until_a_write(self):
        a = self.jobs.start("http://b/", {"name": "_nv1"}, 0, 0)
        again = self.jobs.start("http://b/", {"name": "_nv1"}, 0, 0)
        self.assertEqual(again["job_id"], a["job_id"])
        self.assertTrue(again["shared"])
        self.fake.gate.release()
        self.assertTrue(wait_for(lambda: self.jobs.status(a["job_id"])["status"] == "completed"))
        cached = self.jobs.start("http://b/", {"name": "_nv1"}, 0, 0)
        self.assertEqual((cached["job_id"], cached["status"]), (a["job_id"], "completed"))
        self.assertEqual(len(self.fake.calls), 1)
        self.jobs.invalidate()
        fresh = self.jobs.start("http://b/", {"name": "_nv1"}, 0, 0)
        self.assertNotEqual(fresh["job_id"], a["job_id"])
        # A different page of the same function is a different request.
        page = self.jobs.start("http://b/", {"name": "_nv1"}, 100, 50)
        self.assertNotEqual(page["job_id"], fresh["job_id"])

    def test_busy_waits_for_the_decompile_then_returns_none(self):
        self.jobs.start("http://b/", {"name": "_nv1"}, 0, 0)
        self.assertTrue(wait_for(lambda: self.fake.running == 1))
        threading.Timer(0.1, self.fake.gate.release).start()
        self.assertIsNone(self.jobs.busy())

    def test_busy_reports_after_the_wait_runs_out(self):
        self.jobs.start("http://b/", {"name": "_nv1"}, 0, 0)
        self.assertTrue(wait_for(lambda: self.fake.running == 1))
        out = self.jobs.busy()
        self.assertEqual(out["error"], "Ghidra is running a decompile")
        self.assertEqual(out["status"], "running")

    def test_idle_status_and_unknown_job(self):
        self.assertEqual(self.jobs.status(), {"status": "idle", "queued": 0})
        self.assertEqual(self.jobs.status("nope")["status"], "unknown")


class StartWait(unittest.TestCase):
    def test_fast_result_comes_back_with_the_request_and_slow_one_as_a_job(self):
        be = FakeBackend()
        with mock.patch.object(decompile_jobs.requests, "get", be.get):
            jobs = decompile_jobs.DecompileJobs(start_wait=3.0)
            be.gate.release()
            r = jobs.start("http://x/", {"name": "a"}, 0, 0)
            self.assertEqual((r["status"], r["result"]["decompiled"]), ("completed", "fn a"))
            jobs._start_wait = 0.05
            r = jobs.start("http://x/", {"name": "b"}, 0, 0)
            self.assertIn(r["status"], ("queued", "running"))
            self.assertIsNone(r["result"])
            be.gate.release()
            self.assertTrue(wait_for(lambda: jobs.status(r["job_id"])["status"] == "completed"))

    def test_the_wait_does_not_hold_up_status_calls(self):
        be = FakeBackend()
        with mock.patch.object(decompile_jobs.requests, "get", be.get):
            jobs = decompile_jobs.DecompileJobs(start_wait=3.0)
            got = {}
            t = threading.Thread(target=lambda: got.update(jobs.start("http://x/", {"name": "a"}, 0, 0)))
            t.start()
            self.assertTrue(wait_for(lambda: be.calls))
            t0 = time.monotonic()
            self.assertEqual(jobs.status()["status"], "running")
            self.assertLess(time.monotonic() - t0, 1.0)
            be.gate.release()
            t.join(5)
            self.assertEqual(got["status"], "completed")


class BatchDecompileSerialization(unittest.TestCase):
    """batch_decompile opens its own decompiler session: it must not run at the same time as a queued decompile."""

    def setUp(self):
        self.jobs = decompile_jobs.DecompileJobs(wait_seconds=5)
        self.jobs.busy = lambda: None     # as serve_mcp.py --read-only leaves it: reads answer while a decompile runs
        self.jobs_patch = mock.patch.object(bridge, "decompile_jobs", self.jobs)
        self.jobs_patch.start()
        self.lock = threading.Lock()
        self.running = {"decompile": 0, "batch": 0, "together": 0}
        self.decompile_gate, self.batch_gate = threading.Event(), threading.Event()
        self.threads = []

    def tearDown(self):
        self.decompile_gate.set()
        self.batch_gate.set()
        for thread in self.threads:
            thread.join(10)
        self.assertTrue(wait_for(lambda: self.jobs._worker is None))
        self.jobs_patch.stop()

    def _run(self, kind, gate):
        with self.lock:
            self.running[kind] += 1
            self.running["together"] = max(self.running["together"],
                                           self.running["decompile"] + self.running["batch"])
        gate.wait(10)
        with self.lock:
            self.running[kind] -= 1

    def _get(self, url, params=None, timeout=None):
        if url.endswith("list_programs"):
            return mock.Mock(headers={"X-Ghidra-Program": "aa" * 32})
        if url.endswith("get_bytes"):
            return mock.Mock(ok=True, text="c3", headers={"X-Ghidra-Program": "aa" * 32})
        self._run("decompile", self.decompile_gate)
        response = mock.Mock(headers={"X-Ghidra-Program": "aa" * 32})
        response.raise_for_status = lambda: None
        response.json = lambda: {"decompiled": "fn"}
        return response

    def _post(self, url, json=None, timeout=None, headers=None):
        self._run("batch", self.batch_gate)
        return mock.Mock(ok=True, text='{"functions": [], "total": 0}')

    def _start(self, target, *args):
        thread = threading.Thread(target=target, args=args)
        thread.start()
        self.threads.append(thread)
        return thread

    def test_batch_decompile_waits_for_a_running_decompile(self):
        with mock.patch.object(bridge.requests, "get", side_effect=self._get), \
             mock.patch.object(bridge.requests, "post", side_effect=self._post):
            self._start(bridge.decompile_function, "f")
            self.assertTrue(wait_for(lambda: self.running["decompile"] == 1))
            self._start(bridge.batch_decompile, ["0x1"])
            time.sleep(0.2)
            self.assertEqual(self.running["batch"], 0, "batch_decompile ran beside a queued decompile")
            self.decompile_gate.set()
            self.assertTrue(wait_for(lambda: self.running["batch"] == 1))
            self.batch_gate.set()
            self.threads[1].join(10)
        self.assertEqual(self.running["together"], 1)

    def test_other_reads_answer_while_a_batch_runs(self):
        with mock.patch.object(bridge.requests, "get", side_effect=self._get), \
             mock.patch.object(bridge.requests, "post", side_effect=self._post):
            self._start(bridge.batch_decompile, ["0x1"])
            self.assertTrue(wait_for(lambda: self.running["batch"] == 1))
            self.assertEqual(bridge.get_bytes("0x1"), "c3")    # a plain read does not take the decompiler's lock
            self.batch_gate.set()


if __name__ == "__main__":
    unittest.main()
