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
import decompile_jobs  # noqa: E402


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


if __name__ == "__main__":
    unittest.main()
