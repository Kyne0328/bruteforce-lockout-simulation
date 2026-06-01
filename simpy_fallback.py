"""
Minimal SimPy-compatible fallback used only when the official simpy package is
not installed. It supports the subset required by this project:
Environment, timeout(), process(), run(until=...), and Resource(capacity=1+).

When the real simpy package is installed, simulation.py imports and uses it
instead of this fallback.
"""

from __future__ import annotations

import heapq
import itertools
from collections import deque
from typing import Deque, Generator, Optional, Tuple


class Timeout:
    def __init__(self, delay: float) -> None:
        if delay < 0:
            raise ValueError("Timeout delay cannot be negative")
        self.delay = float(delay)


class Request:
    def __init__(self, resource: "Resource") -> None:
        self.resource = resource
        self.proc: Optional[Generator] = None
        self.granted = False

    def __enter__(self) -> "Request":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.resource.release(self)


class Environment:
    def __init__(self) -> None:
        self.now = 0.0
        self._queue: list[Tuple[float, int, Generator]] = []
        self._counter = itertools.count()

    def timeout(self, delay: float) -> Timeout:
        return Timeout(delay)

    def process(self, generator: Generator) -> Generator:
        self._schedule(generator, self.now)
        return generator

    def _schedule(self, proc: Generator, when: float) -> None:
        heapq.heappush(self._queue, (float(when), next(self._counter), proc))

    def run(self, until: Optional[float] = None) -> None:
        stop_at = float("inf") if until is None else float(until)
        while self._queue:
            when, _, proc = heapq.heappop(self._queue)
            if when >= stop_at:
                self.now = stop_at
                return
            self.now = when
            try:
                yielded = next(proc)
            except StopIteration:
                continue

            if isinstance(yielded, Timeout):
                self._schedule(proc, self.now + yielded.delay)
            elif isinstance(yielded, Request):
                yielded.proc = proc
                yielded.resource._request(yielded, proc)
            else:
                raise TypeError(f"Unsupported yielded event: {yielded!r}")

        if until is not None:
            self.now = stop_at


class Resource:
    def __init__(self, env: Environment, capacity: int = 1) -> None:
        if capacity <= 0:
            raise ValueError("Resource capacity must be positive")
        self.env = env
        self.capacity = int(capacity)
        self._users = 0
        self._queue: Deque[Tuple[Request, Generator]] = deque()

    def request(self) -> Request:
        return Request(self)

    def _request(self, req: Request, proc: Generator) -> None:
        if self._users < self.capacity:
            self._users += 1
            req.granted = True
            self.env._schedule(proc, self.env.now)
        else:
            self._queue.append((req, proc))

    def release(self, req: Request) -> None:
        if req.granted:
            self._users -= 1
            req.granted = False
        if self._queue and self._users < self.capacity:
            next_req, next_proc = self._queue.popleft()
            self._users += 1
            next_req.granted = True
            self.env._schedule(next_proc, self.env.now)
