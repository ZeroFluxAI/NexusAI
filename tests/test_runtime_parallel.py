import threading
import time

import pytest

from nexusai.runtime.parallel import run_bounded_parallel


def test_parallel_runner_preserves_input_order_and_respects_worker_bound():
    lock = threading.Lock()
    active = 0
    peak = 0

    def task(value):
        def run():
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(0.01 * (4 - value))
            with lock:
                active -= 1
            return value * 2
        return run

    results = run_bounded_parallel(
        tuple(task(value) for value in range(4)), max_workers=2
    )
    assert results == (0, 2, 4, 6)
    assert peak <= 2


def test_parallel_runner_rejects_invalid_limits_and_tasks():
    with pytest.raises(ValueError, match="max_workers"):
        run_bounded_parallel((lambda: 1,), max_workers=0)
    with pytest.raises(ValueError, match="256-task"):
        run_bounded_parallel(tuple(lambda: None for _ in range(257)))
    with pytest.raises(TypeError, match="callable"):
        run_bounded_parallel((None,))


def test_parallel_runner_propagates_task_failure():
    def fail():
        raise RuntimeError("task failed")

    with pytest.raises(RuntimeError, match="task failed"):
        run_bounded_parallel((lambda: 1, fail, lambda: 3), max_workers=2)


def test_parallel_runner_handles_empty_task_list():
    assert run_bounded_parallel(()) == ()
