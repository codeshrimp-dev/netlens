"""Background tasks that stop are started again, and one that keeps stopping is said (app/background.py)."""

import asyncio
import re
from pathlib import Path

from app import background, dashboard
from app.db import connect, init_db


def test_a_task_that_stops_starts_again_and_one_that_keeps_stopping_is_a_problem(tmp_path, monkeypatch):
    monkeypatch.setattr(background, "FIRST_PAUSE_S", 0.001)
    monkeypatch.setattr(background, "_failures", {})
    seen = []

    async def bad():
        seen.append(1)
        if len(seen) <= 3:
            raise RuntimeError("secret detail")
        await asyncio.sleep(60)

    async def main():
        task = background.start("planned updates", bad)
        for _ in range(500):
            await asyncio.sleep(0.005)
            if len(seen) == 4:
                break
        assert len(seen) == 4 and not task.done()
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        assert task.cancelled()

    asyncio.run(main())
    assert background.problems() == [{"name": "planned updates", "times": 3, "error": "RuntimeError"}]
    conn = connect(tmp_path / "t.db")
    init_db(conn)
    texts = [i["text"] for i in dashboard.current_problems(conn)]
    assert any("'planned updates' keeps stopping" in t for t in texts) and not any("secret detail" in t for t in texts)
    monkeypatch.setattr(background, "RECENT_S", -1.0)
    assert background.problems() == []


def test_a_task_that_ends_by_itself_is_left_alone(monkeypatch):
    monkeypatch.setattr(background, "_failures", {})

    async def done():
        return None

    asyncio.run(asyncio.wait_for(_run(done), 2))
    assert background.problems() == []


async def _run(factory):
    await background.start("once", factory)


def test_every_loop_of_the_program_is_supervised():
    source = (Path(__file__).resolve().parent.parent / "app" / "main.py").read_text()
    left = [x for x in re.findall(r"asyncio\.create_task\((.*)", source) if "asyncio.to_thread" not in x]
    assert left == []
