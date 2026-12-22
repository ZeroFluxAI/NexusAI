"""Bounded deterministic concurrency helper for independent scan tasks."""
from __future__ import annotations

from collections.abc import Callable, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from typing import TypeVar


T = TypeVar("T")
R = TypeVar("R")
MAX_PARALLEL_TASKS = 256
MAX_WORKERS = 32


def run_bounded_parallel(
    tasks: Sequence[Callable[[], R]], *, max_workers: int = 4
) -> tuple[R, ...]:
    """Run independent callables with bounded in-flight work and stable ordering.

    Results preserve input order. The first task exception cancels work that
    has not started and is propagated; running tasks are allowed to finish
    during executor shutdown. Callers remain responsible for task timeouts.
    """
    if not isinstance(tasks, Sequence) or isinstance(tasks, (str, bytes)):
        raise TypeError("tasks must be a sequence of zero-argument callables.")
    if len(tasks) > MAX_PARALLEL_TASKS:
        raise ValueError(f"tasks exceeds the {MAX_PARALLEL_TASKS}-task limit.")
    if any(not callable(task) for task in tasks):
        raise TypeError("Every task must be callable.")
    if type(max_workers) is not int or not 1 <= max_workers <= MAX_WORKERS:
        raise ValueError(f"max_workers must be an integer from 1 to {MAX_WORKERS}.")
    if not tasks:
        return ()

    results: list[R | None] = [None] * len(tasks)
    next_index = 0
    pending: dict[Future[R], int] = {}
    with ThreadPoolExecutor(max_workers=min(max_workers, len(tasks))) as executor:
        while next_index < len(tasks) and len(pending) < max_workers:
            pending[executor.submit(tasks[next_index])] = next_index
            next_index += 1
        while pending:
            completed, _ = wait(tuple(pending), return_when=FIRST_COMPLETED)
            for future in completed:
                index = pending.pop(future)
                try:
                    results[index] = future.result()
                except BaseException:
                    for remaining in pending:
                        remaining.cancel()
                    raise
                if next_index < len(tasks):
                    pending[executor.submit(tasks[next_index])] = next_index
                    next_index += 1
    return tuple(results)  # type: ignore[return-value]
