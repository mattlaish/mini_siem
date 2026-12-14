"""Strict local-only configuration. No remote configuration authority."""
import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path

MIB = 1024 * 1024


def strict_object(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError('duplicate configuration key')
        result[k] = v
    return result


def integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError('configuration integer outside permitted range')
    return value


@dataclass(frozen=True)
class Listener:
    protocol: str
    bind_address: str
    port: int


@dataclass(frozen=True)
class Config:
    queue_dir: Path
    listeners: tuple
    max_events: int
    max_queue_bytes: int
    max_disk_bytes: int
    min_free_bytes: int
    max_frame_bytes: int
    max_connections: int
    idle_timeout_seconds: int
    frame_timeout_seconds: int
    tcp_framing: str

    @classmethod
    def load(cls, path):
        with open(path, 'rb') as f:
            raw = f.read(65537)
        if len(raw) > 65536:
            raise ValueError('configuration too large')
        return cls.parse(json.loads(raw, object_pairs_hook=strict_object))

    @classmethod
    def parse(cls, obj):
        allowed = {'queue_dir', 'listeners', 'max_events', 'max_queue_bytes',
                   'max_disk_bytes', 'min_free_bytes', 'max_frame_bytes',
                   'max_connections', 'idle_timeout_seconds',
                   'frame_timeout_seconds', 'tcp_framing'}
        if not isinstance(obj, dict) or set(obj) - allowed or not {'queue_dir', 'listeners'} <= set(obj):
            raise ValueError('invalid configuration fields')
        if not isinstance(obj['queue_dir'], str):
            raise ValueError('queue_dir must be an absolute path')
        directory = Path(obj['queue_dir'])
        if not directory.is_absolute() or '..' in directory.parts or directory == Path('/'):
            raise ValueError('invalid queue_dir')
        listeners = []
        if not isinstance(obj['listeners'], list) or not 1 <= len(obj['listeners']) <= 16:
            raise ValueError('invalid listeners')
        for item in obj['listeners']:
            if not isinstance(item, dict) or set(item) != {'protocol', 'bind_address', 'port'}:
                raise ValueError('invalid listener fields')
            if item['protocol'] not in ('udp', 'tcp') or not isinstance(item['bind_address'], str) or '%' in item['bind_address']:
                raise ValueError('invalid listener protocol/address')
            addr = str(ipaddress.ip_address(item['bind_address']))
            listener = Listener(item['protocol'], addr, integer(item['port'], 1, 65535))
            if listener in listeners:
                raise ValueError('duplicate listener')
            listeners.append(listener)
        frame = integer(obj.get('max_frame_bytes', MIB), 1, MIB)
        logical = integer(obj.get('max_queue_bytes', 256*MIB), frame, 64*1024*MIB)
        disk = integer(obj.get('max_disk_bytes', 512*MIB), 16*MIB, 128*1024*MIB)
        if disk < logical + 8*MIB:
            raise ValueError('disk budget must exceed logical quota by at least 8 MiB')
        framing = obj.get('tcp_framing', 'auto')
        if framing not in ('auto', 'newline', 'octet'):
            raise ValueError('invalid TCP framing')
        return cls(directory, tuple(listeners), integer(obj.get('max_events', 100000), 1, 10000000),
                   logical, disk, integer(obj.get('min_free_bytes', 64*MIB), 0, 128*1024*MIB),
                   frame, integer(obj.get('max_connections', 64), 1, 256),
                   integer(obj.get('idle_timeout_seconds', 60), 1, 3600),
                   integer(obj.get('frame_timeout_seconds', 30), 1, 3600), framing)
