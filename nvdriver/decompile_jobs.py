"""Decompile jobs on the dedicated backend: one at a time, queued, cached.

The headless backend decompiles one function at a time. Several MCP clients (parallel agents) share it, so:

- a decompile request is queued (FIFO, one worker thread) and always gets its own job ID; an identical request
  (same target, offset and limit) that is queued, running or completed returns that job instead of starting a
  second one;
- completed results are reused until the program may have changed: any write call (`invalidate()`, called by
  the bridge on every POST) stops them being reused, and so does a program switch made by any other client:
  every result carries `program`, the start of the SHA-256 of the file it was decompiled from, and a finished
  result is shared only while the backend still has that file open;
- other backend calls do not fail while a decompile runs: `busy()` waits for the backend to become free, up to
  `wait_seconds`, and only then reports it busy.
"""

from collections import OrderedDict, deque
from concurrent.futures import Future
from threading import Condition, Lock, Thread
from time import monotonic
from urllib.parse import urljoin
from uuid import uuid4

import requests

MAX_JOBS = 64          # job records kept for status queries and reuse
MAX_QUEUE = 32         # queued (not yet running) decompiles
START_WAIT = 5.0       # how long a new request waits for its own result before it returns only a job ID
IDENTITY_WAIT = 5.0    # how long to wait for the backend to name its program before a finished result is shared
WAIT_SECONDS = 60.0    # how long another call waits for running and queued decompiles


def program_of(response):
    """Which file the backend had open when it gave this reply ("" when it does not say)."""
    return str(response.headers.get("X-Ghidra-Program") or "")[:16]


class DecompileJobs:
    def __init__(self, wait_seconds=WAIT_SECONDS, start_wait=0.0):
        self._cv = Condition()
        self._decompiler = Lock()    # one backend decompile at a time, queued job or batch_decompile
        self._jobs = OrderedDict()   # job_id -> [key, target, queued_at, started_at, Future]
        self._by_key = {}            # key -> job_id whose result a new identical request may share
        self._queue = deque()        # (job_id, offset, limit) not yet started
        self._active = None
        self._backend = None
        self._wait = wait_seconds
        self._start_wait = start_wait
        self._worker = None

    @staticmethod
    def _key(target, offset, limit):
        return (tuple(sorted(target.items())), int(offset or 0), int(limit or 0))

    def start(self, backend, target, offset, limit):
        key = self._key(target, offset, limit)
        self._drop_if_switched(backend, key)
        with self._cv:
            same = self._by_key.get(key)
            if same in self._jobs:
                fut = self._jobs[same][4]
                if not fut.done() or "error" not in fut.result()[1]:
                    return {"accepted": True, "shared": True, **self._finished_or_running(same)}
            if len(self._queue) >= MAX_QUEUE:
                return {"accepted": False, "error": "decompile queue full (%d waiting)" % len(self._queue),
                        "queued": len(self._queue)}
            job_id = uuid4().hex
            self._jobs[job_id] = [key, target, monotonic(), None, Future()]
            self._by_key[key] = job_id
            self._trim()
            self._queue.append((job_id, offset, limit))
            self._backend = backend
            if self._worker is None:
                self._worker = Thread(target=self._drain, daemon=True, name="ghidra-decompile")
                self._worker.start()
            return {"accepted": True, **self._finished_or_running(job_id)}

    def _drop_if_switched(self, backend, key):
        """Do not share a finished result when another program is open now, or when that is not known."""
        with self._cv:
            job_id = self._by_key.get(key)
            if job_id not in self._jobs or not self._jobs[job_id][4].done():
                return
            program = self._jobs[job_id][4].result()[1].get("program")
        try:
            same = program == program_of(requests.get(urljoin(backend, "list_programs"), timeout=IDENTITY_WAIT))
        except requests.RequestException:
            same = False
        if not same:
            with self._cv:
                if self._by_key.get(key) == job_id:
                    self._by_key.pop(key)

    def _finished_or_running(self, job_id):
        """The snapshot, after up to start_wait seconds for the result. Called with the lock held."""
        fut = self._jobs[job_id][4]
        if self._start_wait:    # even a zero wait would release the lock
            self._cv.wait_for(fut.done, self._start_wait)
        if fut.done() and job_id not in self._jobs:     # trimmed while this call waited
            return {"job_id": job_id, "status": "completed", "result": fut.result()[1]}
        return self._snapshot(job_id)

    def _trim(self):
        while len(self._jobs) > MAX_JOBS:
            old, rec = next(iter(self._jobs.items()))
            if not rec[4].done():
                return
            self._jobs.pop(old)
            if self._by_key.get(rec[0]) == old:
                self._by_key.pop(rec[0])

    def _drain(self):
        while True:
            with self._cv:
                if not self._queue:
                    self._worker = None
                    return
                job_id, offset, limit = self._queue.popleft()
                rec = self._jobs[job_id]
                rec[3] = monotonic()
                self._active = job_id
                backend, target = self._backend, rec[1]
            try:
                with self._decompiler:     # batch_decompile holds it too: the backend runs one decompile at a time
                    response = requests.get(urljoin(backend, "decompile_function"),
                                            params={**target, "offset": offset, "limit": limit}, timeout=(5, None))
                response.raise_for_status()
                payload = response.json()
                payload["program"] = program_of(response)
            except (requests.RequestException, ValueError) as exc:
                payload = {"error": str(exc)}
            with self._cv:
                rec[4].set_result((monotonic(), payload))
                self._active = None
                self._cv.notify_all()

    def _snapshot(self, job_id):
        _key, target, queued, started, fut = self._jobs[job_id]
        if fut.done():
            finished, payload = fut.result()
            state = "failed" if "error" in payload else "completed"
            elapsed = finished - (started or queued)
        elif started is None:
            state, payload, elapsed = "queued", None, monotonic() - queued
        else:
            state, payload, elapsed = "running", None, monotonic() - started
        out = {"job_id": job_id, "status": state, "target": target, "elapsed_seconds": round(elapsed, 1),
               "result": payload}
        if state == "queued":
            ids = [j for j, _o, _l in self._queue]
            out["queue_position"] = ids.index(job_id) + 1 if job_id in ids else None
        return out

    def status(self, job_id=None):
        with self._cv:
            job_id = job_id or self._active
            if job_id is None:
                return {"status": "idle", "queued": len(self._queue)}
            if job_id not in self._jobs:
                return {"status": "unknown", "job_id": job_id}
            return self._snapshot(job_id)

    def invalidate(self):
        """The program may have changed (a write call): completed results are no longer shared with new
        requests. Queued and running jobs are kept; their callers asked before the change."""
        with self._cv:
            for key, job_id in list(self._by_key.items()):
                rec = self._jobs.get(job_id)
                if rec is None or rec[4].done():
                    self._by_key.pop(key)

    def exclusive(self):
        """Held while a decompile that does not go through the queue (batch_decompile) runs, so that the backend
        never runs two at once. Other backend calls do not take it."""
        return self._decompiler

    def busy(self):
        """None when no decompile is running or queued; otherwise wait up to wait_seconds, then report busy."""
        deadline = monotonic() + self._wait
        with self._cv:
            while self._active is not None or self._queue:
                left = deadline - monotonic()
                if left <= 0:
                    out = {"error": "Ghidra is running a decompile", "queued": len(self._queue)}
                    if self._active is not None:
                        out.update(self._snapshot(self._active))
                    return out
                self._cv.wait(left)
            return None
