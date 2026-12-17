"""When a WebRLED run counts as complete (scripts/webrled/score_webrled.py `completed`)."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _module():
    spec = importlib.util.spec_from_file_location(
        "score_webrled", ROOT / "scripts" / "webrled" / "score_webrled.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _meta(limit, started, finished):
    return {"time_limit_s": limit, "started": started, "finished": finished}


def test_one_hour_runs_are_judged_as_before():
    completed = _module().completed
    meta = _meta(3600, "2026-10-29T06:33:50Z", "2026-10-29T06:40:00Z")
    assert completed(meta, "... Reached 1 hours. ...")
    assert not completed(meta, "Reached 3 hours.")
    assert not completed(meta, "")


def test_longer_runs_need_the_end_line_and_the_whole_budget():
    completed = _module().completed
    full = _meta(10800, "2026-12-17T06:00:00Z", "2026-12-17T09:01:00Z")
    early = _meta(10800, "2026-12-17T06:00:00Z", "2026-12-17T07:05:00Z")
    assert completed(full, "Reached 3 hours.")
    assert completed(full, "Reached 3.0 hours.")
    assert not completed(early, "Reached 1 hours.")
    assert not completed(full, "no end line")
    assert not completed({"time_limit_s": 10800}, "Reached 3 hours.")
