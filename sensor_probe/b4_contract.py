"""B4 v1: fixed data-only jobs and result pages. No executable queries."""
import base64
import datetime as dt
from . import transport_contract as t, b2_contract as m

MAX_PAGE=256*1024
MAX_RAW_WIRE=4*((t.MAX_RAW+2)//3)+16384
MAX_ROWS=1000
MAX_PAGES=10
PREDICATES=('severity','src_ip','dst_ip','src_port','dst_port','event_code')
FAILURES=('PARTIAL','STALE','EXPIRED','UNAUTHORIZED','ERROR','UNAVAILABLE')
ACTIONS=('remote.search','raw.fetch','metadata.search')
IDENTITY = ('installation_id', 'site_id', 'probe_id', 'generation', 'policy_revision')

def instant(s):
    t.timestamp(s);return dt.datetime.fromisoformat(s.replace('Z','+00:00'))

def text(v,n=256):
    if not isinstance(v,str) or not 1<=len(v.encode())<=n or any(ord(c)<32 or ord(c)==127 for c in v):raise ValueError('B4 text')
    return v

def grant(g):
    t.fields(g,('principal','site_id','probe_id','source_scope','action','expires_at','revision'))
    text(g['principal'],128);t.uid(g['site_id']);t.uid(g['probe_id']);instant(g['expires_at']);m.integer(g['revision'],1,2**31-1)
    if g['action'] not in ACTIONS:raise ValueError('B4 action')
    if not isinstance(g['source_scope'],list) or not 1<=len(g['source_scope'])<=256 or sorted(set(g['source_scope']))!=g['source_scope']:raise ValueError('B4 grant scope')
    for ip in g['source_scope']:t.ip(ip)
    return g

def query(q,kind,policy=None):
    if kind=='raw.fetch':
        t.fields(q,('event_id','raw_sha256','content_sha256','raw_length','finding_id'))
        t.uid(q['event_id']);m.hexhash(q['raw_sha256']);m.hexhash(q['content_sha256']);m.integer(q['raw_length'],1,t.MAX_RAW)
        if q['finding_id'] is not None:m.hexhash(q['finding_id'])
        return q
    if kind not in ('remote.search','metadata.search'):raise ValueError('B4 job kind')
    t.fields(q,('start','end','event_id','predicates'))
    duration=instant(q['end'])-instant(q['start'])
    if not dt.timedelta(0)<duration<=dt.timedelta(hours=24):raise ValueError('B4 time range')
    if q['event_id'] is not None:t.uid(q['event_id'])
    p=q['predicates']
    if not isinstance(p,dict) or not set(p)<=set(PREDICATES):raise ValueError('B4 predicate')
    for k,v in p.items():
        if v is None:raise ValueError('B4 null predicate')
        m.projection({**dict.fromkeys(m.FIELDS),k:v})
        if policy is not None and (k not in policy['fields'] or k=='event_code' and v not in policy['event_codes']):raise ValueError('B4 predicate not authorized')
    return q

def job(j,a=None):
    t.fields(j,('kind','version','job_id','action',*IDENTITY,'authority_sha256','origin_ip','grant_revision','grant_sha256','created_at','deadline_at','query','request_sha256'))
    if j['kind']!='intelligent_search_job_v1' or type(j['version']) is not int or j['version']!=1:raise ValueError('B4 job version')
    for k in ('job_id',*IDENTITY[:-1]):t.uid(j[k])
    for k in ('policy_revision','grant_revision'):m.integer(j[k],1,2**31-1)
    for k in ('authority_sha256','grant_sha256','request_sha256'):m.hexhash(j[k])
    t.ip(j['origin_ip'])
    if not dt.timedelta(0)<instant(j['deadline_at'])-instant(j['created_at'])<=dt.timedelta(seconds=30):raise ValueError('B4 deadline')
    if j['action'] not in ('remote.search','raw.fetch'):raise ValueError('B4 remote action')
    if j['request_sha256']!=t.sha({k:v for k,v in j.items() if k!='request_sha256'}):raise ValueError('B4 request hash')
    if a is not None:
        if any(j[k]!=a[k] for k in IDENTITY) or j['authority_sha256']!=t.sha(a) or j['origin_ip'] not in a['policy']:raise ValueError('B4 job authority')
    query(j['query'],j['action'],a['policy'][j['origin_ip']] if a is not None else None)
    return j

def cursor(c):
    t.fields(c,('generation','change_seq','query','after'))
    t.uid(c['generation']);m.hexhash(c['query']);m.integer(c['change_seq'],0,2**63-1);m.integer(c['after'],1,2**63-1)
    return c

def lease(l,a=None):
    t.fields(l,('job','ordinal','cursor','lease_sha256'))
    j=job(l['job'],a);m.integer(l['ordinal'],0,MAX_PAGES-1)
    if l['cursor'] is not None:cursor(l['cursor'])
    if (l['ordinal']==0)!=(l['cursor'] is None) or j['action']=='raw.fetch' and l['ordinal']!=0:raise ValueError('B4 lease cursor')
    if l['cursor'] is not None and l['cursor']['generation']!=j['generation']:raise ValueError('B4 lease generation')
    if l['lease_sha256']!=t.sha({k:v for k,v in l.items() if k!='lease_sha256'}):raise ValueError('B4 lease hash')
    return l

def poll(p):
    t.fields(p,('kind','version','authority_sha256'))
    if p['kind']!='intelligent_search_poll_v1' or type(p['version']) is not int or p['version']!=1:raise ValueError('B4 poll version')
    m.hexhash(p['authority_sha256']);return p

def row(r):
    t.fields(r,('sequence','event_id','received_at','origin_ip','origin_port','origin_transport','raw_length','raw_sha256','content_sha256','status','partial','projection'))
    t.uid(r['event_id']);t.ip(r['origin_ip']);instant(r['received_at']);m.integer(r['sequence'],1,2**63-1);m.integer(r['origin_port'],0,65535);m.integer(r['raw_length'],1,t.MAX_RAW)
    if r['origin_transport'] not in ('udp','tcp') or r['status'] not in ('PENDING',*m.STATUSES) or type(r['partial']) is not bool:raise ValueError('B4 row state')
    m.hexhash(r['raw_sha256']);m.hexhash(r['content_sha256']);m.projection(r['projection'])
    return r

def raw_bytes(value):
    if not isinstance(value,str) or len(value)>4*((t.MAX_RAW+2)//3):raise ValueError('B4 raw encoding size')
    raw=base64.b64decode(value,validate=True)
    if not 1<=len(raw)<=t.MAX_RAW or base64.b64encode(raw).decode('ascii')!=value:raise ValueError('B4 raw encoding')
    raw.decode('utf-8','strict');return raw

def result(r):
    t.fields(r,('kind','version','job_id','request_sha256','lease_sha256','ordinal','status','rows','next','raw_b64','snapshot','coverage'))
    if r['kind']!='intelligent_search_result_v1' or type(r['version']) is not int or r['version']!=1:raise ValueError('B4 result version')
    t.uid(r['job_id']);m.hexhash(r['request_sha256']);m.hexhash(r['lease_sha256']);m.integer(r['ordinal'],0,MAX_PAGES-1)
    if r['status'] not in ('OK',*FAILURES) or r['coverage'] not in ('OBSERVED_SNAPSHOT','INCOMPLETE_PROJECTION','NOT_AVAILABLE'):raise ValueError('B4 result status')
    if not isinstance(r['rows'],list) or len(r['rows'])>100:raise ValueError('B4 page rows')
    for x in r['rows']:row(x)
    if r['next'] is not None:cursor(r['next'])
    if r['snapshot'] is not None:m.integer(r['snapshot'],0,2**63-1)
    if r['raw_b64'] is not None:
        raw_bytes(r['raw_b64'])
        if r['status']!='OK' or len(r['rows'])!=1 or r['next'] is not None:raise ValueError('B4 raw result shape')
    if r['status']!='OK' and (r['rows'] or r['next'] is not None or r['raw_b64'] is not None or r['snapshot'] is not None or r['coverage']!='NOT_AVAILABLE'):raise ValueError('B4 failure result')
    if len(t.canonical(r))>(MAX_RAW_WIRE if r['raw_b64'] is not None else MAX_PAGE):raise ValueError('B4 result size')
    return r

def ack(a,r):
    t.fields(a,('kind','version','job_id','ordinal','result_sha256','receipt_id'))
    if a['kind']!='intelligent_search_receipt_v1' or type(a['version']) is not int or a['version']!=1 or (a['job_id'],a['ordinal'],a['result_sha256'])!=(r['job_id'],r['ordinal'],t.sha(r)):raise ValueError('B4 result receipt')
    t.uid(a['receipt_id']);return a
