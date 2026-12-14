"""Bounded Phase 4 wire contract. Hashes are UTF-8, not control-plane ASCII."""
import datetime as dt
import hashlib
import ipaddress
import json
import re
import uuid

LEGACY_MAX_EVENTS = 64
MAX_EVENTS = 256
MAX_BATCH = 8 * 1024**2
MAX_RAW = 1024**2

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode('utf-8')

def sha(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()

def fields(obj, keys):
    if not isinstance(obj, dict) or set(obj) != set(keys):
        raise ValueError('invalid fields')

def uid(v):
    if not isinstance(v,str) or str(uuid.UUID(v)) != v: raise ValueError('invalid UUID')
    return v

def ip(v):
    if not isinstance(v,str) or '%' in v or str(ipaddress.ip_address(v)) != v: raise ValueError('invalid IP')
    return v

def timestamp(v):
    if not isinstance(v,str) or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z',v): raise ValueError('invalid timestamp')
    dt.datetime.fromisoformat(v)
    return v

def event(e):
    fields(e, ('event_id','received_at','source','raw'))
    uid(e['event_id']); timestamp(e['received_at'])
    s=e['source']; fields(s, ('sender_ip','sender_port','transport')); ip(s['sender_ip'])
    if type(s['sender_port']) is not int or not 0<=s['sender_port']<=65535 or s['transport'] not in ('udp','tcp'): raise ValueError('invalid sender')
    if not isinstance(e['raw'],str) or not 0<len(e['raw'].encode('utf-8'))<=MAX_RAW: raise ValueError('invalid raw')
    return e

def batch(b):
    fields(b, ('protocol_version','probe_id','batch_id','created_at','events'))
    if type(b['protocol_version']) is not int or b['protocol_version']!=1: raise ValueError('unsupported version')
    uid(b['probe_id']); uid(b['batch_id']); timestamp(b['created_at'])
    es=b['events']
    if not isinstance(es,list) or not 1<=len(es)<=MAX_EVENTS: raise ValueError('invalid event count')
    for e in es: event(e)
    if len({e['event_id'] for e in es})!=len(es): raise ValueError('duplicate event ID')
    if len(canonical(b))>MAX_BATCH: raise ValueError('batch too large')
    return b

def routing(site, sender):
    return 'site:'+uid(site)+':ip:'+ip(sender)

def receipt(probe,event_id):
    return 'probe:'+uid(probe)+':event:'+uid(event_id)

def content_hash(site,probe,e):
    return sha({'site_id':uid(site),'probe_id':uid(probe),'routing_key':routing(site,e['source']['sender_ip']),'event':event(e)})

def ack(b,a,code):
    batch(b)
    fields(a, ('status','probe_id','batch_id','payload_sha256','event_count','new_events','duplicate_events','journal_receipt','accepted_at','stored'))
    if (code,a['status']) not in ((202,'ACCEPTED'),(200,'DUPLICATE_ACCEPTED'),(200,'DUPLICATE_EVENTS')): raise ValueError('invalid ACK status')
    if (a['probe_id'],a['batch_id'],a['payload_sha256'])!=(b['probe_id'],b['batch_id'],sha(b)): raise ValueError('ACK binding mismatch')
    n=len(b['events'])
    if any(type(a[k]) is not int or not 0<=a[k]<=n for k in ('event_count','new_events','duplicate_events')) or a['event_count']!=n or a['new_events']+a['duplicate_events']!=n: raise ValueError('ACK count mismatch')
    if type(a['stored']) is not bool or (not a['new_events'] and not a['stored']) or (a['status']=='ACCEPTED' and (not a['new_events'] or a['stored'])) or (a['status']=='DUPLICATE_EVENTS' and (a['new_events'] or not a['stored'])): raise ValueError('ACK state mismatch')
    uid(a['journal_receipt']); timestamp(a['accepted_at'])
    return a
