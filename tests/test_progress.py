import io
import sys
import pytest

from core.progress import ProgressTracker


def test_non_verbose_is_silent(capsys):
    with ProgressTracker(verbose=False, total_stages=3) as tracker:
        tracker.stage("Stage 1")
        tracker.advance()
        tracker.stage("Stage 2")
        tracker.advance()
        tracker.stage("Stage 3")
        tracker.advance()

    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out == ""


def test_timings_recorded():
    with ProgressTracker(verbose=False, total_stages=3) as tracker:
        tracker.stage("Alpha")
        tracker.advance()
        tracker.stage("Beta")
        tracker.advance()
        tracker.stage("Gamma")
        tracker.advance()

    timings = tracker.timings
    assert len(timings) == 3
    assert timings[0][0] == "Alpha"
    assert timings[1][0] == "Beta"
    assert timings[2][0] == "Gamma"
    assert all(isinstance(t[1], float) and t[1] >= 0 for t in timings)


def test_timings_elapsed_positive():
    import time

    with ProgressTracker(verbose=False, total_stages=2) as tracker:
        tracker.stage("Slow stage")
        time.sleep(0.01)
        tracker.advance()
        tracker.stage("Fast stage")
        tracker.advance()

    timings = tracker.timings
    assert timings[0][1] >= 0.01
    assert timings[1][1] >= 0.0


def test_verbose_prints_timing_summary(capsys):
    with ProgressTracker(verbose=True, total_stages=2) as tracker:
        tracker.stage("First")
        tracker.advance()
        tracker.stage("Second")
        tracker.advance()

    captured = capsys.readouterr()
    assert "Stage timings:" in captured.err
    assert "First" in captured.err
    assert "Second" in captured.err
    assert "Total" in captured.err


def test_finish_closes_bar():
    tracker = ProgressTracker(verbose=False, total_stages=1)
    tracker.__enter__()
    tracker.stage("Only stage")
    tracker.advance()
    tracker.finish()
    assert tracker._bar is None


def test_stage_name_tracking():
    with ProgressTracker(verbose=False, total_stages=2) as tracker:
        tracker.stage("My stage")
        tracker.advance()
        tracker.stage("Other stage")
        tracker.advance()

    names = [t[0] for t in tracker.timings]
    assert names == ["My stage", "Other stage"]
