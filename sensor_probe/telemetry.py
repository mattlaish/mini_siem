"""Optional v1 monitoring extension. No authority or queue mutation.

Rates are collector-local monotonic window observations, not Central storage EPS.
"""
from . import control_contract as c

VERSION = 1
WINDOW_MS = 30000
MAX_WINDOW_MS = 90000
RATE_KEYS = ('receive_milli_eps', 'commit_milli_eps', 'ack_milli_eps')
EXTRA_COUNTERS = ('accepted', 'acknowledged', 'invalid_frames', 'connection_refusals',
                  'tcp_idle_closes', 'shutdown_incomplete_frames',
                  'tcp_unprocessed_stream_closes', 'tcp_discarded_buffer_bytes')
COVERAGE = ('NOT_APPLICABLE', 'AVAILABLE_OBSERVED_ONLY', 'PARTIAL_OR_UNAVAILABLE')
DIAGNOSTICS = ('PERMANENT_REJECTION', 'AUTHORIZATION_BLOCKED', 'QUALIFICATION_BLOCKED',
               'CAPABILITY_MISMATCH', 'RETRYABLE_OR_UNAVAILABLE', 'UNCLASSIFIED_REJECTION')
LIMIT_KEYS = ('max_events', 'max_raw_bytes', 'max_disk_bytes', 'min_free_bytes')


class RateSampler:
    """One baseline and one completed window; never bridge a reset or long gap."""
    def __init__(self):
        self.baseline = self.previous = None
        self.result = self.unknown()

    @staticmethod
    def unknown():
        return {'window_ms': None, **dict.fromkeys(RATE_KEYS)}

    def observe(self, ms, counts):
        counts = tuple(counts)
        if (self.previous is None or ms <= self.previous[0] or
                ms - self.previous[0] > MAX_WINDOW_MS or
                any(a < b for a, b in zip(counts, self.previous[1])) or
                ms - self.baseline[0] > MAX_WINDOW_MS):
            self.baseline = (ms, counts)
            self.result = self.unknown()
        elif ms - self.baseline[0] >= WINDOW_MS:
            elapsed = ms - self.baseline[0]
            delta = [a-b for a,b in zip(counts,self.baseline[1])]
            # Check each protocol counter independently before summing.
            values = [v*1000000//elapsed for v in (delta[0]+delta[1],delta[2],delta[3])]
            self.result = ({'window_ms': elapsed, **dict(zip(RATE_KEYS, values))}
                           if all(0 <= v <= c.MAX_COUNTER for v in values) else self.unknown())
            self.baseline = (ms, counts)
        self.previous = (ms, counts)
        return dict(self.result)


def validate(obj):
    c.fields(obj, ('version','rates','collection','disk_bytes','free_bytes','limits','kernel_drop_coverage','rejection_state','rejection_http_status','rejection_code'))
    c.number(obj['version'], VERSION, VERSION)
    r = obj['rates']; c.fields(r, ('window_ms', *RATE_KEYS))
    if r['window_ms'] is None:
        if any(r[k] is not None for k in RATE_KEYS): raise ValueError('invalid unknown rates')
    else:
        c.number(r['window_ms'], WINDOW_MS, MAX_WINDOW_MS)
        for k in RATE_KEYS: c.number(r[k])
    c.fields(obj['collection'], EXTRA_COUNTERS)
    for v in obj['collection'].values(): c.number(v)
    for k in ('disk_bytes','free_bytes'): c.number(obj[k])
    c.fields(obj['limits'], LIMIT_KEYS)
    for k in LIMIT_KEYS: c.number(obj['limits'][k], 0 if k=='min_free_bytes' else 1)
    if obj['kernel_drop_coverage'] not in COVERAGE or obj['rejection_state'] not in (None, *DIAGNOSTICS):
        raise ValueError('invalid telemetry enum')
    state,status,code=obj['rejection_state'],obj['rejection_http_status'],obj['rejection_code']
    if status is None:
        if code is not None or state not in (None,'CAPABILITY_MISMATCH'):
            raise ValueError('invalid local rejection')
    else:
        from .transport import rejection_code, rejection_state
        c.number(status,100,599)
        if status in (200,202) or (code is not None and rejection_code(status,{'error':code}) != code) or rejection_state(status,code)!=state:
            raise ValueError('invalid reported rejection')
    return obj


def backlog(heartbeat):
    """Report-time capacity assessment, not an alert or admission guarantee."""
    if heartbeat is None: return 'UNKNOWN'
    q = heartbeat['queue']; t = heartbeat.get('telemetry')
    if t:
        limits = t['limits']
        if (q['events'] >= limits['max_events'] or q['bytes'] >= limits['max_raw_bytes'] or
                t['disk_bytes'] >= limits['max_disk_bytes'] or t['free_bytes'] < limits['min_free_bytes']):
            return 'AT_LIMIT'
    return 'PENDING' if q['events'] else 'EMPTY'
