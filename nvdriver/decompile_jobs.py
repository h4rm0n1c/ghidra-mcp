"""Track the dedicated backend's single active decompile."""

from concurrent.futures import Future
from threading import Lock, Thread
from time import monotonic
from urllib.parse import urljoin
from uuid import uuid4

import requests


class DecompileJobs:
    def __init__(self):
        self._lock = Lock()
        self._jobs = {}
        self._active = None

    def start(self, backend, target, offset, limit):
        with self._lock:
            if self._active is not None:
                return {"accepted": False, **self._snapshot(self._active)}
            job_id = uuid4().hex
            result = Future()
            self._jobs[job_id] = (target, monotonic(), result)
            if len(self._jobs) > 32:
                self._jobs.pop(next(iter(self._jobs)))
            self._active = job_id
            Thread(
                target=self._run,
                args=(job_id, backend, target, offset, limit, result),
                daemon=True,
                name="ghidra-decompile",
            ).start()
            return {"accepted": True, **self._snapshot(job_id)}

    def _run(self, job_id, backend, target, offset, limit, result):
        try:
            response = requests.get(
                urljoin(backend, "decompile_function"),
                params={**target, "offset": offset, "limit": limit},
                timeout=(5, None),
            )
            response.raise_for_status()
            payload = response.json()
        except (requests.RequestException, ValueError) as exc:
            payload = {"error": str(exc)}
        with self._lock:
            result.set_result((monotonic(), payload))
            self._active = None

    def _snapshot(self, job_id):
        target, started, result = self._jobs[job_id]
        if result.done():
            finished, payload = result.result()
            state = "failed" if "error" in payload else "completed"
        else:
            finished, payload, state = monotonic(), {}, "running"
        return {
            "job_id": job_id,
            "status": state,
            "target": target,
            "elapsed_seconds": round(finished - started, 1),
            "result": payload if state != "running" else None,
        }

    def status(self, job_id=None):
        with self._lock:
            job_id = job_id or self._active
            if job_id is None:
                return {"status": "idle"}
            if job_id not in self._jobs:
                return {"status": "unknown", "job_id": job_id}
            return self._snapshot(job_id)

    def busy(self):
        with self._lock:
            if self._active is None:
                return None
            return {
                "error": "Ghidra is running a decompile",
                **self._snapshot(self._active),
            }
