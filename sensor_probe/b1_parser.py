"""Isolated, immutable built-in B1 projection worker; no listener/storage startup."""
import json
import sys
import hashlib
import ipaddress
import re

MAX_DERIVATIVE = 65536
REVISION = 'b1-builtins-1'
JSON_ONLY = 'b1-json-only-1'
PROFILES = (REVISION, JSON_ONLY)


def profile_revision(value):
    if not isinstance(value, str) or value not in PROFILES:
        raise ValueError('unknown immutable B1 parser profile')
    return value


# Canonical data-only profile bundle, immutable per generation. Each origin
# has an explicit built-in parser and a bounded subset of the existing JSON
# field mapping contract. No runtime profile database, scripts or regex.
CONFIG_KIND = 'b1-source-profiles-1'
MAP_KEYS = ('map_host','map_message','map_app','map_msgid','map_severity','map_timestamp')
MAX_PROFILE_BYTES = 4096


def profile_spec(value, origins=None):
    if isinstance(value,str):return profile_revision(value)
    if not isinstance(value,dict) or set(value)!= {'kind','sources'} or value['kind']!=CONFIG_KIND:
        raise ValueError('invalid source parser profile bundle')
    sources=value['sources']
    if not isinstance(sources,dict) or not 1<=len(sources)<=8:
        raise ValueError('source parser profile count')
    if origins is not None and set(sources)!=set(origins):raise ValueError('source parser profile coverage')
    for ip,rule in sources.items():
        if not isinstance(ip,str) or '%' in ip or str(ipaddress.ip_address(ip))!=ip:raise ValueError('source parser profile origin')
        if not isinstance(rule,dict) or set(rule)!= {'base','mapping'}:raise ValueError('source parser profile rule')
        profile_revision(rule['base'])
        mapping=rule['mapping']
        if not isinstance(mapping,dict) or not set(mapping)<=set(MAP_KEYS):raise ValueError('source parser mapping fields')
        for names in mapping.values():
            if not isinstance(names,str) or not 1<=len(names)<=128 or len(names.split(','))>8 or len(set(names.split(',')))!=len(names.split(',')) or not all(re.fullmatch(r'[A-Za-z0-9_-]{1,48}(?:\.[A-Za-z0-9_-]{1,48})?',key) for key in names.split(',')):
                raise ValueError('source parser mapping keys')
    if len(profile_bytes(value))>MAX_PROFILE_BYTES:raise ValueError('source parser profile size')
    return value


def profile_bytes(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf-8')


def source_revision(spec, origin):
    profile_spec(spec)
    if isinstance(spec,str):return spec
    rule=spec['sources'].get(origin)
    if rule is None:raise ValueError('source parser profile missing origin')
    # Include contract kind and origin: another source cannot substitute its
    # revision even when it happens to use an identical field mapping.
    return 'b1-config-1-'+hashlib.sha256(profile_bytes({'kind':CONFIG_KIND,'origin':origin,'rule':rule})).hexdigest()


def revision_name(value):
    if isinstance(value,str) and re.fullmatch(r'b1-config-1-[0-9a-f]{64}',value):return value
    return profile_revision(value)


def _project(raw, origin, received, profile=REVISION):
    from listener import parse_syslog
    from normalize import extract_fields, normalized_field_rows
    from event_storage_v2 import normalized_projection
    profile_spec(profile)
    if isinstance(profile,dict):
        source_revision(profile,origin)
        rule=profile['sources'][origin]
        # Existing listener mapping engine, with exactly one trusted origin
        # rule; selection never depends on fields claimed inside the Raw.
        from listener import set_profiles
        set_profiles([{'name':source_revision(profile,origin),'match_type':'source_ip','match_value':origin,**rule['mapping']}])
        base=rule['base']
    else:
        base=profile
    if base == REVISION:
        event = parse_syslog(raw, origin)
    else:
        # Explicit JSON-only parser. No auto-detection, regex enrichment or
        # text-derived fields for unsupported input; retain raw independently.
        from listener import _try_parse_json_event, set_profiles
        if isinstance(profile,str):set_profiles([])
        event = _try_parse_json_event(raw, origin)
        if event is None:
            p = normalized_projection({'received_at': received, 'peer_ip': origin,
                                       'format': 'unknown'}, {})
            p.pop('raw_event', None); p.pop('fields', None)
            return {'projection': p, 'fields': {}, 'partial': True}
    event['received_at'] = received
    event['peer_ip'] = origin
    fields = extract_fields(event.get('message'), [], event.get('_json'))
    partial = len(fields) > 256
    bounded = {}
    for key, value in list(fields.items())[:256]:
        name, text, _ = next(normalized_field_rows({key: value}))
        if name != key or text != str(value) or name in bounded:
            partial = True
        if name not in bounded:
            bounded[name] = text
    p = normalized_projection(event, bounded)
    # Raw evidence is independently authoritative, not a parser derivative.
    p.pop('raw_event', None)
    p.pop('fields', None)
    for key, value in list(p.items()):
        if isinstance(value, str) and len(value) > 16384:
            p[key] = value[:16384]
            partial = True
    result = {'projection': p, 'fields': bounded, 'partial': partial}
    def size():
        return len(json.dumps(result, ensure_ascii=False, allow_nan=False).encode('utf-8'))
    while bounded and size() > MAX_DERIVATIVE:
        bounded.pop(next(reversed(bounded)))
        result['partial'] = True
    if size() > MAX_DERIVATIVE:
        # Keep the typed fields, not oversized text derivatives.
        for key in ('message', 'hostname', 'user_name', 'destination', 'app_name', 'device_timestamp', 'proc_id', 'msg_id', 'event_code', 'event_type', 'vendor', 'product'):
            if isinstance(p.get(key), str):
                p[key] = p[key][:256]
        result['partial'] = True
    if size() > MAX_DERIVATIVE:
        raise ValueError('projection exceeds bound')
    return result


def project(raw, origin, received, profile=REVISION):
    # A worker invocation is isolated. Also avoid retaining profile rules if
    # the callable is used directly in a trusted local process.
    from listener import set_profiles
    set_profiles([])
    try:return _project(raw,origin,received,profile)
    finally:set_profiles([])


def main():
    # B6: mirror the existing B3 bounded worker; never raise inherited limits.
    # This is process resource containment, not an OS sandbox.
    import resource
    for limit, bound in ((resource.RLIMIT_AS, 512 * 1024**2), (resource.RLIMIT_CPU, 2), (resource.RLIMIT_CORE, 0)):
        soft, hard = resource.getrlimit(limit)
        cap = min(x for x in (bound, soft, hard) if x != resource.RLIM_INFINITY)
        resource.setrlimit(limit, (cap, cap))
    raw = sys.stdin.buffer.read(8 * 1024 * 1024 + 1)
    if len(raw) > 8 * 1024 * 1024:
        raise ValueError('parser input limit')
    data = json.loads(raw)
    print(json.dumps(project(data['raw'], data['origin'], data['received'], data.get('profile', REVISION)), ensure_ascii=False, allow_nan=False))


if __name__ == '__main__':
    main()
