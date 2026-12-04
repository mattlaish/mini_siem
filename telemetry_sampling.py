"""Bounded per-process sampling of expensive exact read-only observations."""
import copy
from datetime import datetime, timezone
import threading
import time
from collections import OrderedDict

WORK_SAMPLE_SECONDS = 30


class SampleUnavailable(ValueError):
    """A recent observation failed; no previous success can be substituted."""


class SampleCache:
    def __init__(self, ttl=WORK_SAMPLE_SECONDS, max_keys=8, clock=time.monotonic, wall=time.time):
        self.ttl, self.max_keys = ttl, max_keys
        self.clock, self.wall = clock, wall
        self._lock = threading.Lock()
        self._samples = OrderedDict()

    def get(self, key, load):
        # Single-flight: concurrent callers do not launch duplicate full scans.
        # No stale successful result is returned after a failed refresh.
        with self._lock:
            current = self._samples.get(key)
            if current is not None and self.clock() - current[0] < self.ttl:
                self._samples.move_to_end(key)
                if current[3]:
                    raise SampleUnavailable("Event work observation unavailable; retry after the sampling interval")
                return copy.deepcopy(current[1]), current[2]
            self._samples.pop(key, None)
            observed_at = datetime.fromtimestamp(self.wall(), timezone.utc).isoformat()
            try:
                result = load()
            except Exception:
                self._remember(key, None, observed_at, True)
                raise
            # Rate-limit even if a slow query consumed the interval. The timestamp
            # records the beginning of the sample, not the current request time.
            self._remember(key, result, observed_at, False)
            return copy.deepcopy(result), observed_at

    def _remember(self, key, result, observed_at, failed):
        self._samples[key] = (self.clock(), copy.deepcopy(result), observed_at, failed)
        while len(self._samples) > self.max_keys:
            self._samples.popitem(last=False)
