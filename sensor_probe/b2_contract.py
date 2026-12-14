"""Track B metadata v1. Separate namespace, never a raw-upload ACK."""
import json
import re
import unicodedata
from . import transport_contract as t
from .config import strict_object
from .b1_parser import REVISION, profile_spec, source_revision, revision_name

KIND = 'intelligent_metadata_v1'
ACK = 'intelligent_metadata_ack_v1'
CAP = 'intelligent_metadata_capability_v1'
KIND_V2 = 'intelligent_metadata_v2'
ACK_V2 = 'intelligent_metadata_ack_v2'
CAP_V2 = 'intelligent_metadata_capability_v2'
GENERATION_KEYS = ('installation_id','generation')


def generation_scope(obj):
    for k in GENERATION_KEYS:t.uid(obj[k])
    return {k:obj[k] for k in GENERATION_KEYS}


def parser_scope(obj):
    if 'parser_profile' not in obj:return {}
    value=profile_spec(obj['parser_profile'],obj.get('policy'))
    if value==REVISION or not all(k in obj for k in GENERATION_KEYS):raise ValueError('noncanonical parser profile scope')
    return {'parser_profile':value}


def check_parser(entry, scope):
    if entry['projection_revision'].rsplit(':',1)[0]!=source_revision(scope.get('parser_profile',REVISION),entry['origin_ip']):raise ValueError('metadata parser profile drift')


def capability(site,probe,grant):
    v2=all(k in grant for k in GENERATION_KEYS)
    return {'kind':CAP_V2 if v2 else CAP,'version':2 if v2 else 1,'site_id':site,'probe_id':probe,
            'policy_revision':grant['policy_revision'],'policy_sha256':t.sha(grant['policy']),
            **(generation_scope(grant) if v2 else {}),**parser_scope(grant)}


def capability_check(a):
    if not isinstance(a,dict):raise ValueError('metadata capability object')
    v2=a.get('kind')==CAP_V2
    t.fields(a,('kind','version','site_id','probe_id','policy_revision','policy_sha256',*(GENERATION_KEYS if v2 else ()),*parser_scope(a)))
    if a['kind']!=(CAP_V2 if v2 else CAP) or type(a['version']) is not int or a['version']!=(2 if v2 else 1):raise ValueError('metadata capability')
    t.uid(a['site_id']);t.uid(a['probe_id']);integer(a['policy_revision'],1,2**31-1);hexhash(a['policy_sha256'])
    if v2:generation_scope(a)
    return a

MAX_BATCH = 256*1024
MAX_ENTRY = 4096
MAX_EVENTS = 64
FIELDS = ('format','severity','src_ip','dst_ip','src_port','dst_port','event_code')
FORMATS = ('rfc3164','rfc5424','cef','json','unknown')
STATUSES = ('READY','RAW_ONLY','ERROR')


def integer(v,lo,hi):
    if type(v) is not int or not lo<=v<=hi: raise ValueError('metadata integer')
    return v


def hexhash(v):
    if not isinstance(v,str) or not re.fullmatch('[0-9a-f]{64}',v): raise ValueError('metadata hash')
    return v


def code(v):
    if not isinstance(v,str) or not 1<=len(v.encode('utf-8'))<=64 or any(unicodedata.category(c).startswith('C') for c in v):raise ValueError('metadata code')
    return v


def policy(obj):
    """Explicit source policy. Free-form event codes never permitted by type alone."""
    if not isinstance(obj,dict) or not 1<=len(obj)<=256:raise ValueError('metadata policy required')
    for origin,p in obj.items():
        t.ip(origin);t.fields(p,('fields','event_codes'))
        fs=p['fields']; cs=p['event_codes']
        if not isinstance(fs,list) or not all(isinstance(f,str) and f in FIELDS for f in fs) or sorted(set(fs))!=fs:raise ValueError('metadata policy fields')
        if not isinstance(cs,list) or len(cs)>256 or not all(isinstance(c,str) for c in cs) or sorted(set(cs))!=cs:raise ValueError('metadata policy codes')
        for c in cs:code(c)
        if cs and 'event_code' not in fs:raise ValueError('metadata code policy')
    return obj


def projection(p):
    t.fields(p,FIELDS)
    for k,v in p.items():
        if v is None:continue
        if k=='format' and v not in FORMATS:raise ValueError('metadata format')
        if k=='severity':integer(v,0,10)
        if k in ('src_ip','dst_ip'):t.ip(v)
        if k in ('src_port','dst_port'):integer(v,0,65535)
        if k=='event_code':code(v)
    return p


def permitted(entry,p):
    rule=p.get(entry['origin_ip'])
    if rule is None:raise ValueError('metadata source denied')
    for k,v in entry['projection'].items():
        if v is not None and (k not in rule['fields'] or (k=='event_code' and v not in rule['event_codes'])):raise ValueError('metadata field denied')


def filtered(p,rule):
    result=dict.fromkeys(FIELDS)
    for k in rule['fields']:
        v=p.get(k)
        if k=='event_code' and v not in rule['event_codes']:continue
        candidate={**dict.fromkeys(FIELDS),k:v}
        try:projection(candidate)
        except (ValueError,TypeError,UnicodeError):continue
        result[k]=v
    return result


def revision(v):
    if not isinstance(v,str) or not re.fullmatch(r'[a-z0-9-]+:[1-9][0-9]{0,9}',v):raise ValueError('metadata projection revision')
    revision_name(v.rsplit(':',1)[0])
    return integer(int(v.rsplit(':',1)[1]),1,2**31-1)


def entry(e):
    t.fields(e,('event_id','received_at','origin_ip','origin_port','origin_transport','raw_length','raw_sha256','content_sha256','storage_ref','projection_revision','projection_status','projection'))
    t.uid(e['event_id']);t.uid(e['storage_ref']);t.timestamp(e['received_at']);t.ip(e['origin_ip'])
    integer(e['origin_port'],0,65535);integer(e['raw_length'],1,t.MAX_RAW)
    if e['origin_transport'] not in ('udp','tcp'):raise ValueError('metadata transport')
    hexhash(e['raw_sha256']);hexhash(e['content_sha256']);revision(e['projection_revision'])
    if e['projection_status'] not in STATUSES:raise ValueError('metadata status')
    projection(e['projection'])
    if e['projection_status']=='ERROR' and any(v is not None for v in e['projection'].values()):raise ValueError('error projection')
    if len(t.canonical(e))>MAX_ENTRY:raise ValueError('metadata entry size')
    return e


def batch(b):
    if not isinstance(b,dict):raise ValueError('metadata batch object')
    v2=b.get('kind')==KIND_V2
    t.fields(b,('kind','version','probe_id','batch_id','created_at','policy_revision','entries',*(GENERATION_KEYS if v2 else ())))
    if b['kind']!=(KIND_V2 if v2 else KIND) or type(b['version']) is not int or b['version']!=(2 if v2 else 1):raise ValueError('metadata version')
    if v2:generation_scope(b)
    t.uid(b['probe_id']);t.uid(b['batch_id']);t.timestamp(b['created_at']);integer(b['policy_revision'],1,2**31-1)
    if not isinstance(b['entries'],list) or not 1<=len(b['entries'])<=MAX_EVENTS:raise ValueError('metadata count')
    for e in b['entries']:
        entry(e)
        if not v2:check_parser(e,{})
    if len({(e['event_id'],e['projection_revision']) for e in b['entries']})!=len(b['entries']):raise ValueError('duplicate metadata key')
    if len(t.canonical(b))>MAX_BATCH:raise ValueError('metadata batch size')
    return b


def decode(raw,validator=batch,limit=MAX_BATCH):
    if not isinstance(raw,bytes) or not 1<=len(raw)<=limit:raise ValueError('metadata wire size')
    def bad(_):raise ValueError('nonfinite metadata')
    v=json.loads(raw.decode('utf-8'),object_pairs_hook=strict_object,parse_constant=bad)
    validator(v)
    if t.canonical(v)!=raw:raise ValueError('noncanonical metadata wire')
    return v


def ack(b,a):
    batch(b);t.fields(a,('kind','version','probe_id','batch_id','payload_sha256','event_count','new_events','duplicate_events','metadata_receipt','accepted_at'))
    if a['kind']!=(ACK_V2 if b['version']==2 else ACK) or type(a['version']) is not int or a['version']!=b['version']:raise ValueError('metadata ACK version')
    if (a['probe_id'],a['batch_id'],a['payload_sha256'])!=(b['probe_id'],b['batch_id'],t.sha(b)):raise ValueError('metadata ACK binding')
    n=len(b['entries'])
    for k in ('event_count','new_events','duplicate_events'):integer(a[k],0,n)
    if a['event_count']!=n or a['new_events']+a['duplicate_events']!=n:raise ValueError('metadata ACK accounting')
    t.uid(a['metadata_receipt']);t.timestamp(a['accepted_at']);return a


def identity(e):
    return {k:v for k,v in e.items() if k not in ('projection_revision','projection_status','projection')}
