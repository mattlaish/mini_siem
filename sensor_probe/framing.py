"""Bounded RFC6587 stream framing; a connection cannot change framing mode."""


class FrameError(ValueError):
    pass


class Framer:
    def __init__(self, limit, mode='auto'):
        self.limit = limit
        self.mode = mode
        self.buffer = bytearray()
        self.expected = None

    @property
    def pending(self):
        return bool(self.buffer) or self.expected is not None

    def feed(self, data):
        # Caller supplies bounded recv chunks. Yield immediately so an invalid
        # later frame does not undo a previously complete durable event.
        self.buffer.extend(data)
        if self.mode == 'auto' and self.buffer:
            self.mode = 'octet' if 48 <= self.buffer[0] <= 57 else 'newline'
        while self.buffer:
            if self.mode == 'newline':
                end = self.buffer.find(b'\n')
                if end < 0:
                    if len(self.buffer) > self.limit + 1 or (len(self.buffer) == self.limit + 1 and self.buffer[-1] != 13):
                        raise FrameError('oversized newline frame')
                    return
                frame = bytes(self.buffer[:end])
                del self.buffer[:end+1]
                if frame.endswith(b'\r'):
                    frame = frame[:-1]
                if not frame or len(frame) > self.limit:
                    raise FrameError('empty or oversized frame')
                yield frame
            else:
                if self.expected is None:
                    end = self.buffer.find(b' ')
                    max_digits = len(str(self.limit))
                    prefix = self.buffer if end < 0 else self.buffer[:end]
                    if (not prefix or len(prefix) > max_digits or prefix[0] == 48
                            or any(not 48 <= n <= 57 for n in prefix)):
                        raise FrameError('invalid octet-count prefix')
                    if end < 0:
                        return
                    self.expected = int(prefix)
                    if self.expected > self.limit:
                        raise FrameError('oversized octet frame')
                    del self.buffer[:end+1]
                if len(self.buffer) < self.expected:
                    return
                frame = bytes(self.buffer[:self.expected])
                del self.buffer[:self.expected]
                self.expected = None
                yield frame

    def finish(self):
        if self.pending:
            raise FrameError('truncated TCP frame')
