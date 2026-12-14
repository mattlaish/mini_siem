"""Shared bounded v1 control-plane contract; never contains executable settings."""
import hashlib
import json
import re
import ipaddress

VERSION = 1
INTERVAL = 30
OFFLINE_SECONDS = 90
MAX_COUNTER = 2**63-1
COUNTERS = ('udp_received','tcp_received','refused','kernel_drop_count')
ERRORS = (None,'COLLECTOR_DEGRADED','CONFIG_REJECTED','CONFIG_BIND_FAILED','CONFIG_PERSIST_FAILED')


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)


def config_hash(obj):
    return hashlib.sha256(canonical(obj).encode('ascii')).hexdigest()


def number(v, lo=0, hi=MAX_COUNTER):
    if type(v) is not int or not lo <= v <= hi:
        raise ValueError('invalid integer')
    return v


def fields(obj, expected):
    if not isinstance(obj, dict) or set(obj) != set(expected):
        raise ValueError('invalid fields')


def configuration(obj):
    fields(obj, ('listeners','max_events','max_queue_bytes'))
    listeners=obj['listeners']
    if not isinstance(listeners,list) or not 1<=len(listeners)<=16:
        raise ValueError('invalid listeners')
    unique=set()
    for item in listeners:
        fields(item, ('protocol','bind_address','port'))
        if item['protocol'] not in ('udp','tcp') or not isinstance(item['bind_address'],str) or '%' in item['bind_address']:
            raise ValueError('invalid listener')
        key=(item['protocol'],str(ipaddress.ip_address(item['bind_address'])),number(item['port'],1,65535))
        if key in unique or key[1]!=item['bind_address']: raise ValueError('duplicate or noncanonical listener')
        unique.add(key)
    number(obj['max_events'],1,10000000)
    number(obj['max_queue_bytes'],1,64*1024**3)
    return obj


def heartbeat(obj):
    base = ('protocol_version','probe_version','sequence','uptime_seconds','applied_config_revision','applied_config_sha256','queue','collection','health')
    fields(obj, (*base, 'telemetry') if isinstance(obj, dict) and 'telemetry' in obj else base)
    if type(obj['protocol_version']) is not int or obj['protocol_version']!=VERSION:
        raise ValueError('PROTOCOL_VERSION_UNSUPPORTED')
    if not isinstance(obj['probe_version'],str) or not re.fullmatch(r'[0-9][0-9A-Za-z.+_-]{0,63}',obj['probe_version']): raise ValueError('invalid version')
    number(obj['sequence'],1);number(obj['uptime_seconds']);number(obj['applied_config_revision'])
    h=obj['applied_config_sha256']
    if obj['applied_config_revision']==0:
        if h is not None: raise ValueError('invalid revision hash')
    elif not isinstance(h,str) or not re.fullmatch('[0-9a-f]{64}',h): raise ValueError('invalid revision hash')
    fields(obj['queue'],('events','bytes','oldest_age_seconds','last_ack_at'))
    for k in ('events','bytes','oldest_age_seconds'):number(obj['queue'][k])
    if obj['queue']['last_ack_at'] is not None:
        from .transport_contract import timestamp
        timestamp(obj['queue']['last_ack_at'])
    fields(obj['collection'],COUNTERS)
    for v in obj['collection'].values():number(v)
    fields(obj['health'],('state','last_error_code'))
    if obj['health']['state'] not in ('HEALTHY','DEGRADED') or obj['health']['last_error_code'] not in ERRORS:
        raise ValueError('invalid health')
    if 'telemetry' in obj:
        from .telemetry import validate
        validate(obj['telemetry'])
    return obj
