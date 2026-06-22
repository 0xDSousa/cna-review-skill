import logging
import sys
import time

from tqdm import tqdm


class TqdmLogHandler(logging.Handler):
    """Logging handler that routes log messages through tqdm.write() so they
    appear above the progress bar without corrupting it."""

    def emit(self, record: logging.LogRecord) -> None:
        """Format and write the log record via tqdm.write() to avoid corrupting the progress bar."""
        try:
            msg = self.format(record)
            tqdm.write(msg, file=sys.stderr)
        except Exception:
            self.handleError(record)


class ProgressTracker:
    """Tracks pipeline progress with a tqdm outer bar + inner status line.

    When verbose=True, displays a progress bar on stderr and routes log
    messages through tqdm.write(). When verbose=False, is completely silent
    — no progress bar, no log output to stderr.

    The TqdmLogHandler is attached to a per-instance logger (not the shared
    root 'cna-review' logger) so multiple ProgressTracker instances (e.g. in
    tests) don't fight over the root logger's handler list.
    """

    _instance_counter = 0

    def __init__(self, verbose: bool = False, total_stages: int | None = None):
        """Initialize the progress tracker.

        Args:
            verbose: If True, display a tqdm progress bar on stderr and route
                log messages through tqdm.write(). If False, completely silent.
            total_stages: Total number of pipeline stages for the progress bar.
                If None, the bar is indeterminate.
        """
        self.verbose = verbose
        self.total_stages = total_stages
        self._bar: tqdm | None = None
        self._timings: list[tuple[str, float]] = []
        self._stage_start: float | None = None
        self._current_stage: str | None = None
        self._log_handler: TqdmLogHandler | None = None
        self._finished = False
        # Per-instance logger so concurrent trackers don't interfere with
        # each other's handler lists. Propagation to the root 'cna-review'
        # logger ensures messages still reach other handlers (if any).
        ProgressTracker._instance_counter += 1
        self._logger = logging.getLogger(f"cna-review.progress.{ProgressTracker._instance_counter}")
        self._logger.propagate = True

    def __enter__(self) -> "ProgressTracker":
        """Enter context: configure logging and create the tqdm bar if verbose."""
        self._configure_logging()
        if self.verbose:
            self._bar = tqdm(
                total=self.total_stages,
                file=sys.stderr,
                desc="Starting",
                bar_format="{desc} |{bar}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}]",
                leave=True,
            )
        return self

    def __exit__(
        self,
        exc_type: type | None,
        exc_val: BaseException | None,
        exc_tb: object | None,
    ) -> bool:
        """Exit context: finish the tracker. Does not suppress exceptions."""
        self.finish()
        return False

    def _configure_logging(self) -> None:
        """Attach or configure the TqdmLogHandler on the per-instance logger."""
        if self.verbose:
            self._logger.setLevel(logging.INFO)
            self._log_handler = TqdmLogHandler()
            self._log_handler.setFormatter(
                logging.Formatter("[%(name)s] %(levelname)s: %(message)s")
            )
            self._logger.addHandler(self._log_handler)
        else:
            self._logger.setLevel(logging.WARNING)

    def stage(self, name: str) -> "ProgressTracker":
        """Mark the start of a new stage. Records the previous stage's timing
        and updates the bar description. Does NOT advance the bar — call
        advance() at the end of the stage."""
        self._record_timing()
        self._current_stage = name
        self._stage_start = time.perf_counter()
        if self._bar is not None:
            self._bar.set_description(name)
        return self

    def _record_timing(self) -> None:
        """Record the elapsed time of the current stage into _timings."""
        if self._current_stage is not None and self._stage_start is not None:
            elapsed = time.perf_counter() - self._stage_start
            self._timings.append((self._current_stage, elapsed))

    def advance(self):
        """Advance the outer bar by one step (call at end of each stage)."""
        if self._bar is not None and (self._bar.total is None or self._bar.n < self._bar.total):
            self._bar.update(1)

    def finish(self):
        """Record the last stage's timing, close the bar, print timing summary.
        Idempotent — safe to call multiple times."""
        if self._finished:
            return
        self._finished = True

        self._record_timing()
        self._current_stage = None
        self._stage_start = None

        if self._bar is not None:
            if self._bar.total is not None and self._bar.n < self._bar.total:
                self._bar.update(self._bar.total - self._bar.n)
            self._bar.set_description("Done")
            self._bar.close()
            self._bar = None

        if self.verbose and self._timings:
            self._print_timing_summary()

        if self._log_handler is not None:
            self._logger.removeHandler(self._log_handler)
            self._log_handler = None

    def _print_timing_summary(self) -> None:
        """Print the per-stage timing summary to stderr via tqdm.write()."""
        lines = ["", "Stage timings:"]
        total = 0.0
        for name, elapsed in self._timings:
            lines.append(f"  {name:<24} {elapsed:>8.2f}s")
            total += elapsed
        lines.append(f"  {'Total':<24} {total:>8.2f}s")
        tqdm.write("\n".join(lines), file=sys.stderr)

    @property
    def timings(self) -> list[tuple[str, float]]:
        """Return a copy of the recorded (stage_name, elapsed_seconds) tuples."""
        return list(self._timings)
