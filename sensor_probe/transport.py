"""Phase 4 local outbox primitives; no automatic live activation.
Only the collector's existing exclusive writer may invoke these operations.
All mutation happens on that thread; network operations belong off that thread.
"""
import http.client
import json
from pathlib import Path
import random
import ssl
import subprocess
import sys
import time
import urllib.parse
import uuid
from . import transport_contract as t
from .config import strict_object
from .enrollment import origin
from .queue import TRANSPORT_SCHEMA, QUARANTINE_SCHEMA, BOUND_SCHEMAS, SCHEMA, utc_now, Refused
import hashlib
import shutil
import os
import stat


def bind(q, central, site, probe):
    central=origin(central);t.uid(site);t.uid(probe)
    with_tx=q.conn
    try:
        with_tx.execute('BEGIN IMMEDIATE')
        version=with_tx.execute('PRAGMA user_version').fetchone()[0]
        if version==SCHEMA:
            with_tx.execute('''CREATE TABLE transport_state (id INTEGER PRIMARY KEY CHECK(id=1), central TEXT NOT NULL, site TEXT NOT NULL, probe TEXT NOT NULL, retired INTEGER NOT NULL CHECK(retired>=0), batch_id TEXT, created_at TEXT, last_sequence INTEGER, payload_hash TEXT, last_ack_at TEXT)''')
            with_tx.execute('INSERT INTO transport_state(id,central,site,probe,retired) VALUES(1,?,?,?,0)',(central,site,probe))
            with_tx.execute(f'PRAGMA user_version={TRANSPORT_SCHEMA}')
        elif version not in BOUND_SCHEMAS:raise ValueError('unknown transport schema')
        state=with_tx.execute('SELECT * FROM transport_state WHERE id=1').fetchone()
        if not state or (state['central'],state['site'],state['probe'])!=(central,site,probe):raise ValueError('outbox identity mismatch')
        with_tx.execute('COMMIT')
    except BaseException:
        if with_tx.in_transaction:with_tx.execute('ROLLBACK')
        raise


def wire_event(row):
    return {'event_id':row['event_id'],'received_at':row['received_at'],'source':{'sender_ip':row['peer_ip'],'sender_port':row['origin_sender_port'],'transport':row['origin_transport']},'raw':row['raw_text']}


def envelope(state, rows, batch_id, created):
    return {'protocol_version':1,'probe_id':state['probe'],'batch_id':batch_id,'created_at':created,'events':[wire_event(r) for r in rows]}


def _check_prefix_row(row, expected):
    # raw_bytes is local accounting, deliberately not part of the wire hash.
    # Verify it independently before publishing or retiring a durable prefix.
    if row['sequence'] != expected or row['raw_bytes'] != len(row['raw_text'].encode('utf-8')):
        raise ValueError('outbox prefix accounting mismatch')


def pending(q,state):
    rows=q.conn.execute('SELECT * FROM events WHERE sequence<=? ORDER BY sequence LIMIT ?',(state['last_sequence'],t.MAX_EVENTS+1)).fetchall()
    if not rows or rows[0]['sequence']!=state['retired']+1 or rows[-1]['sequence']!=state['last_sequence']:raise ValueError('outbox prefix mismatch')
    for i,row in enumerate(rows,state['retired']+1):
        _check_prefix_row(row,i)
    body=t.batch(envelope(state,rows,state['batch_id'],state['created_at']))
    if t.sha(body)!=state['payload_hash']:raise ValueError('outbox hash mismatch')
    return body,rows


def prepare(q, max_events=t.LEGACY_MAX_EVENTS):
    if type(max_events) is not int or not 1 <= max_events <= t.MAX_EVENTS:
        raise ValueError('invalid negotiated batch size')
    c=q.conn
    try:
        c.execute('BEGIN IMMEDIATE');state=c.execute('SELECT * FROM transport_state WHERE id=1').fetchone()
        if not state:raise ValueError('unbound outbox')
        if state['batch_id']:
            body,_=pending(q,state)
        else:
            rows=[];bid=str(uuid.uuid4());created=utc_now();body=None
            # Canonical JSON events are independently encoded inside the array.
            # Count exact UTF-8 bytes, including commas, without O(n^2) re-encoding.
            size=len(t.canonical(envelope(state,[],bid,created)))
            for row in c.execute('SELECT * FROM events ORDER BY sequence LIMIT ?', (max_events,)):
                _check_prefix_row(row,state['retired']+len(rows)+1)
                event_size=len(t.canonical(wire_event(row)))+bool(rows)
                if size+event_size>t.MAX_BATCH:break
                size+=event_size;rows.append(row)
            if rows:
                body=envelope(state,rows,bid,created)
                t.batch(body)
                if len(t.canonical(body))!=size:raise ValueError('batch byte accounting mismatch')
                c.execute('UPDATE transport_state SET batch_id=?,created_at=?,last_sequence=?,payload_hash=? WHERE id=1',(bid,created,rows[-1]['sequence'],t.sha(body)))
        c.execute('COMMIT');return body
    except BaseException:
        if c.in_transaction:c.execute('ROLLBACK')
        raise


def retire(q,body,code,ack):
    t.ack(body,ack,code)
    c=q.conn
    try:
        c.execute('BEGIN IMMEDIATE');state=c.execute('SELECT * FROM transport_state WHERE id=1').fetchone()
        if not state or not state['batch_id']:raise ValueError('no pending batch')
        saved,rows=pending(q,state)
        if t.canonical(saved)!=t.canonical(body):raise ValueError('outbox changed')
        n=len(rows);size=sum(r['raw_bytes'] for r in rows)
        if c.execute('DELETE FROM events WHERE sequence<=?',(state['last_sequence'],)).rowcount!=n:raise ValueError('outbox delete mismatch')
        if c.execute('UPDATE state SET raw_bytes=raw_bytes-? WHERE singleton=1 AND raw_bytes>=?',(size,size)).rowcount!=1:
            raise ValueError('outbox accounting state mismatch')
        c.execute('UPDATE transport_state SET retired=retired+?,last_ack_at=?,batch_id=NULL,created_at=NULL,last_sequence=NULL,payload_hash=NULL WHERE id=1',(n,utc_now()))
        if c.execute('PRAGMA user_version').fetchone()[0]==QUARANTINE_SCHEMA:
            c.execute('DELETE FROM quarantine_rejection')
        c.execute('COMMIT')
    except BaseException:
        if c.in_transaction:c.execute('ROLLBACK')
        raise
    q.retired+=n;q.accepted-=n;q.raw_bytes-=size


# Owner-approved policy B. Only the exact authenticated, pre-admission 400
# UNREPRESENTABLE_RAW_TEXT rejection is eligible. All other errors retain the
# immutable outbox. The writer records evidence; only an offline local operator
# may approve a specific disposition. No Central ACK is synthesized.
QUARANTINE_CODE = 'UNREPRESENTABLE_RAW_TEXT'


def _bad_events(body):
    return [e for e in body['events'] if '\x00' in e['raw']]


def _quarantine_schema(c):
    # Within the existing writer transaction; never executescript (implicit commit).
    if c.execute('PRAGMA user_version').fetchone()[0]==QUARANTINE_SCHEMA:return
    if c.execute('PRAGMA user_version').fetchone()[0]!=TRANSPORT_SCHEMA:
        raise ValueError('unbound quarantine state')
    c.execute('CREATE TABLE quarantine_state (id INTEGER PRIMARY KEY CHECK(id=1), events INTEGER NOT NULL CHECK(events>=0), raw_bytes INTEGER NOT NULL CHECK(raw_bytes>=0), records INTEGER NOT NULL CHECK(records>=0), head TEXT NOT NULL)')
    c.execute("INSERT INTO quarantine_state VALUES(1,0,0,0,'')")
    c.execute('CREATE TABLE quarantine_rejection (id INTEGER PRIMARY KEY CHECK(id=1), batch_id TEXT NOT NULL, payload_hash TEXT NOT NULL, observed_at TEXT NOT NULL, binding_sha256 TEXT NOT NULL)')
    c.execute('CREATE TABLE quarantine_audit (sequence INTEGER PRIMARY KEY, batch_id TEXT NOT NULL UNIQUE, evidence BLOB NOT NULL, digest TEXT NOT NULL)')
    c.execute(f'PRAGMA user_version={QUARANTINE_SCHEMA}')


def _space(q,size):
    # Evidence is stored in the same FULL-sync SQLite transaction, including
    # the complete original batch. No separate file/DB dual-write window.
    reserve=max(2*size+1024*1024,2*1024*1024)
    if q.disk_bytes()+reserve>q.cfg.max_disk_bytes or shutil.disk_usage(q.cfg.queue_dir).free<q.cfg.min_free_bytes+reserve:
        raise Refused('QUARANTINE_DISK_BUDGET')


def record_rejection(q,body,status,reply):
    if status!=400 or rejection_code(status,reply)!=QUARANTINE_CODE or not _bad_events(t.batch(body)):
        return False
    c=q.conn
    try:
        c.execute('BEGIN IMMEDIATE')
        state=c.execute('SELECT * FROM transport_state WHERE id=1').fetchone()
        saved,_=pending(q,state)
        if t.canonical(saved)!=t.canonical(body):raise ValueError('rejection outbox changed')
        if c.execute('PRAGMA user_version').fetchone()[0]!=QUARANTINE_SCHEMA:_space(q,4096)
        _quarantine_schema(c)
        old=c.execute('SELECT * FROM quarantine_rejection WHERE id=1').fetchone()
        binding=t.sha(_binding(c,state))
        if old is None:
            c.execute('INSERT INTO quarantine_rejection VALUES(1,?,?,?,?)',(body['batch_id'],t.sha(body),utc_now(),binding))
        elif (old['batch_id'],old['payload_hash'],old['binding_sha256'])!=(body['batch_id'],t.sha(body),binding):
            raise ValueError('rejection custody mismatch')
        c.execute('COMMIT');return True
    except BaseException:
        if c.in_transaction:c.execute('ROLLBACK')
        raise


def _binding(c,state):
    return {'installation_id':c.execute('SELECT installation_id FROM state WHERE singleton=1').fetchone()[0],
            'central':state['central'],'site':state['site'],'probe':state['probe']}


def _preview(q):
    c=q.conn
    if c.execute('PRAGMA user_version').fetchone()[0]!=QUARANTINE_SCHEMA:raise ValueError('no eligible rejection')
    state=c.execute('SELECT * FROM transport_state WHERE id=1').fetchone()
    rejected=c.execute('SELECT * FROM quarantine_rejection WHERE id=1').fetchone()
    if state is None or rejected is None or state['batch_id'] is None:raise ValueError('no eligible rejection')
    body,rows=pending(q,state)
    binding=_binding(c,state)
    if (rejected['batch_id'],rejected['payload_hash'],rejected['binding_sha256'])!=(body['batch_id'],t.sha(body),t.sha(binding)):raise ValueError('rejection custody mismatch')
    bad=_bad_events(body)
    if not bad:raise ValueError('no independently provable rejected events')
    result={**binding,'batch_id':body['batch_id'],'payload_sha256':t.sha(body),
            'observed_at':rejected['observed_at'],'http_status':400,'error_code':QUARANTINE_CODE,
            'first_sequence':rows[0]['sequence'],'last_sequence':rows[-1]['sequence'],
            'event_count':len(rows),'quarantined_event_ids':[e['event_id'] for e in bad]}
    return result,body,rows


def quarantine_preview(q):
    result,_,_=_preview(q)
    return {**result,'approval_sha256':t.sha(result)}


def _reason(reason):
    if not isinstance(reason,str) or not reason.strip() or len(reason.encode('utf-8'))>512 or any(ord(ch)<32 or ord(ch)==127 for ch in reason):
        raise ValueError('bounded nonempty operator reason required')
    return reason


def quarantine_apply(q,approval,reason):
    if q.capture_fenced():raise Refused('B5_CAPTURE_FENCED')
    _reason(reason);c=q.conn
    if os.geteuid()==0:raise ValueError('quarantine requires the non-root queue owner')
    try:
        c.execute('BEGIN IMMEDIATE')
        result,body,rows=_preview(q)
        if approval!=t.sha(result):raise ValueError('exact quarantine approval required')
        state=c.execute('SELECT * FROM quarantine_state WHERE id=1').fetchone()
        bad=set(result['quarantined_event_ids']);n=len(bad)
        size=sum(r['raw_bytes'] for r in rows if r['event_id'] in bad)
        evidence={**result,'body':body,'actor_uid':os.geteuid(),'reason':reason,'approved_at':utc_now(),
                  'approval_sha256':approval,'previous_digest':state['head'],'disposition':'LOCAL_QUARANTINE_NOT_ACK'}
        raw=t.canonical(evidence);digest=hashlib.sha256(raw).hexdigest()
        _space(q,len(raw))
        c.execute('INSERT INTO quarantine_audit VALUES(?,?,?,?)',(state['records']+1,body['batch_id'],raw,digest))
        # Keep the dense local FIFO invariant without altering any wire event
        # identity/content or later queued sequence. Only surviving rows of
        # this exact rejected prefix receive new local sequence positions.
        for r in rows:
            if r['event_id'] in bad:
                if c.execute('DELETE FROM events WHERE sequence=? AND event_id=?',(r['sequence'],r['event_id'])).rowcount!=1:raise ValueError('quarantine row changed')
        pos=rows[-1]['sequence']
        for r in reversed(rows):
            if r['event_id'] not in bad:
                if r['sequence']!=pos:
                    if c.execute('UPDATE events SET sequence=? WHERE sequence=? AND event_id=?',(pos,r['sequence'],r['event_id'])).rowcount!=1:raise ValueError('quarantine survivor changed')
                pos-=1
        if pos!=rows[0]['sequence']+n-1:raise ValueError('quarantine prefix accounting mismatch')
        if c.execute('UPDATE state SET raw_bytes=raw_bytes-? WHERE singleton=1 AND raw_bytes>=?',(size,size)).rowcount!=1:raise ValueError('quarantine byte accounting mismatch')
        c.execute('UPDATE transport_state SET retired=retired+?,batch_id=NULL,created_at=NULL,last_sequence=NULL,payload_hash=NULL WHERE id=1',(n,))
        c.execute('UPDATE quarantine_state SET events=events+?,raw_bytes=raw_bytes+?,records=records+1,head=? WHERE id=1',(n,size,digest))
        c.execute('DELETE FROM quarantine_rejection')
        c.execute('COMMIT')
    except BaseException:
        if c.in_transaction:c.execute('ROLLBACK')
        raise
    q.retired+=n;q.accepted-=n;q.raw_bytes-=size
    return {'batch_id':body['batch_id'],'evidence_sha256':digest,'quarantined_events':n,'disposition':'LOCAL_QUARANTINE_NOT_ACK'}


def verify_quarantine(c,row,state):
    summary=c.execute('SELECT * FROM quarantine_state WHERE id=1').fetchone()
    if summary is None:raise ValueError('missing quarantine accounting')
    count=size=records=0;head='';last_retired=0;seen=set()
    for audit in c.execute('SELECT * FROM quarantine_audit ORDER BY sequence'):
        data=audit['evidence'];e=json.loads(data,object_pairs_hook=strict_object);body=t.batch(e['body']);bad=_bad_events(body)
        preview={k:v for k,v in e.items() if k not in ('body','actor_uid','reason','approved_at','approval_sha256','previous_digest','disposition')}
        expected={**_binding(c,state),'batch_id':body['batch_id'],'payload_sha256':t.sha(body),'observed_at':e['observed_at'],
                  'http_status':400,'error_code':QUARANTINE_CODE,'first_sequence':e['first_sequence'],'last_sequence':e['last_sequence'],
                  'event_count':len(body['events']),'quarantined_event_ids':[b['event_id'] for b in bad]}
        _reason(e['reason']);t.timestamp(e['approved_at']);t.timestamp(e['observed_at'])
        if (not bad or data!=t.canonical(e) or audit['digest']!=hashlib.sha256(data).hexdigest() or
            audit['batch_id']!=body['batch_id'] or audit['sequence']!=records+1 or e['previous_digest']!=head or
            preview!=expected or e['approval_sha256']!=t.sha(expected) or e['disposition']!='LOCAL_QUARANTINE_NOT_ACK' or
            body['probe_id']!=state['probe'] or type(e['actor_uid']) is not int or e['actor_uid']<=0 or
            type(e['first_sequence']) is not int or type(e['last_sequence']) is not int or
            e['first_sequence']<=last_retired or e['last_sequence']-e['first_sequence']+1!=len(body['events']) or
            e['last_sequence']>row['accepted']):raise ValueError('quarantine audit mismatch')
        for b in bad:
            if b['event_id'] in seen or c.execute('SELECT 1 FROM events WHERE event_id=?',(b['event_id'],)).fetchone():raise ValueError('quarantined event identity mismatch')
            seen.add(b['event_id'])
        last_retired=e['first_sequence']+len(bad)-1
        count+=len(bad);size+=sum(len(b['raw'].encode('utf-8')) for b in bad);records+=1;head=audit['digest']
    if (count,size,records,head)!=(summary['events'],summary['raw_bytes'],summary['records'],summary['head']) or max(count,last_retired)>state['retired']:
        raise ValueError('quarantine accounting mismatch')
    rejected=c.execute('SELECT * FROM quarantine_rejection WHERE id=1').fetchone()
    if rejected:
        t.timestamp(rejected['observed_at'])
        from types import SimpleNamespace
        _preview(SimpleNamespace(conn=c))


def quarantine_list(q):
    if q.conn.execute('PRAGMA user_version').fetchone()[0]!=QUARANTINE_SCHEMA:return []
    # Never return raw evidence or operator free text in status/list.
    result=[]
    for a in q.conn.execute('SELECT batch_id,digest,evidence FROM quarantine_audit ORDER BY sequence'):
        e=json.loads(a['evidence']);result.append({'batch_id':a['batch_id'],'evidence_sha256':a['digest'],
            'quarantined_events':len(e['quarantined_event_ids']),'approved_at':e['approved_at'],'disposition':e['disposition']})
    return result


def quarantine_export(q,batch_id,output):
    t.uid(batch_id)
    if q.conn.execute('PRAGMA user_version').fetchone()[0]!=QUARANTINE_SCHEMA:raise ValueError('no quarantine audit')
    a=q.conn.execute('SELECT evidence,digest FROM quarantine_audit WHERE batch_id=?',(batch_id,)).fetchone()
    if a is None:raise ValueError('unknown quarantine audit')
    if hashlib.sha256(a['evidence']).hexdigest()!=a['digest']:raise ValueError('quarantine export digest mismatch')
    output=Path(output)
    if not output.is_absolute() or output.resolve()!=output:raise ValueError('canonical absolute output required')
    parent=output.parent;info=parent.stat(follow_symlinks=False)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:raise ValueError('private export directory required')
    fd=os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        out=os.open(output.name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
        with os.fdopen(out,'wb') as f:
            f.write(a['evidence']);f.flush();os.fsync(f.fileno())
        os.fsync(fd)
    finally:os.close(fd)
    return {'batch_id':batch_id,'evidence_sha256':a['digest']}


# Only bounded, status-bound machine error codes may leave the HTTPS worker.
# Unknown or malformed bodies are never surfaced, persisted, or treated as ACKs.
REJECTION_CODES = {
    400: frozenset(('INVALID_BATCH','UNREPRESENTABLE_RAW_TEXT')),
    403: frozenset(('PROBE_ID_MISMATCH',)),
    409: frozenset(('BATCH_ID_REUSED_WITH_DIFFERENT_PAYLOAD','EVENT_ID_REUSED_WITH_DIFFERENT_PAYLOAD',
                    'SOURCE_NAMESPACE_CONFLICT','EVENT_ALREADY_PENDING_IN_DIFFERENT_BATCH')),
    503: frozenset(('TRANSPORT_QUALIFICATION_REQUIRED','JOURNAL_CAPACITY','REGISTRY_UNAVAILABLE')),
}


def rejection_code(status, value):
    if not isinstance(value,dict) or set(value)!={'error'} or not isinstance(value['error'],str):return None
    return value['error'] if value['error'] in REJECTION_CODES.get(status,()) else None


def rejection_state(status, code):
    if code in ('INVALID_BATCH','UNREPRESENTABLE_RAW_TEXT','BATCH_ID_REUSED_WITH_DIFFERENT_PAYLOAD',
                'EVENT_ID_REUSED_WITH_DIFFERENT_PAYLOAD','SOURCE_NAMESPACE_CONFLICT','PROBE_ID_MISMATCH'):
        kind='PERMANENT_REJECTION'
    elif code=='TRANSPORT_QUALIFICATION_REQUIRED':kind='QUALIFICATION_BLOCKED'
    elif status in (401,403):kind='AUTHORIZATION_BLOCKED'
    elif status in (413,415):kind='CAPABILITY_MISMATCH'
    elif status in (429,503) or 500<=status<=599 or code=='EVENT_ALREADY_PENDING_IN_DIFFERENT_BATCH':kind='RETRYABLE_OR_UNAVAILABLE'
    else:kind='UNCLASSIFIED_REJECTION'
    return kind


def rejection_diagnostic(body, status, reply, retry):
    code=rejection_code(status,reply)
    return {'state':rejection_state(status,code),'http_status':status,'error_code':code,'batch_id':body['batch_id'],
            'event_count':len(body['events']),'retry_after_seconds':retry,
            'unrepresentable_raw_count':sum('\x00' in e['raw'] for e in body['events'])}


def _upload_request(central,secret,body,cafile=None):
    """Bounded HTTPS request, no redirects. Caller owns scheduling/queue."""
    t.batch(body);p=urllib.parse.urlsplit(origin(central));ctx=ssl.create_default_context(cafile=cafile);ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    conn=http.client.HTTPSConnection(p.hostname,p.port or 443,context=ctx,timeout=10)
    try:
        conn.request('POST','/api/v1/sensor-probes/batches',body=t.canonical(body),headers={'Authorization':'Bearer '+secret,'X-Protocol-Version':'1','Content-Type':'application/json','Accept':'application/json'})
        response=conn.getresponse();raw=response.read(8193)
        if len(raw)>8192:raise ValueError('response too large')
        retry=response.getheader('Retry-After','')
        retry=min(300,int(retry)) if retry.isdigit() and len(retry)<=5 else 0
        if response.status not in (200,202):
            try: code=rejection_code(response.status,json.loads(raw,object_pairs_hook=strict_object))
            except (ValueError,TypeError,UnicodeError):code=None
            return response.status,{'error':code} if code else None,retry
        a=json.loads(raw,object_pairs_hook=strict_object);t.ack(body,a,response.status)
        return response.status,a,0
    finally:conn.close()


# Run one bounded request in a disposable process. This also fences blocking
# libc DNS resolution and slow-drip headers/body, unlike a socket idle timeout.
# Credentials are passed on a private stdin pipe, never argv or environment.
UPLOAD_DEADLINE = 15.0


def upload(central, secret, body, cafile=None, *, diagnostics=False):
    started = time.monotonic()
    t.batch(body)
    payload = t.canonical({'central': origin(central), 'secret': secret,
                           'body': body, 'cafile': str(cafile) if cafile else None})
    # Worker is stdlib-only. Isolate it from site initialization, PYTHONPATH
    # and cwd imports; use the same installed package as this parent.
    package_root = str(Path(__file__).resolve().parent.parent)
    bootstrap = "import sys,runpy; sys.path.insert(0,sys.argv.pop(1)); runpy.run_module('sensor_probe.transport',run_name='__main__')"
    proc = subprocess.Popen([sys.executable, '-I', '-S', '-B', '-c', bootstrap, package_root, '--request-worker'],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, close_fds=True)
    try:
        output, _ = proc.communicate(payload, timeout=max(0, UPLOAD_DEADLINE - (time.monotonic()-started)))
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise TimeoutError("upload deadline exceeded") from None
    except BaseException:
        proc.kill()
        proc.communicate()
        raise
    if time.monotonic()-started >= UPLOAD_DEADLINE:
        raise TimeoutError('upload deadline exceeded')
    if proc.returncode != 0 or len(output) > 16384:
        raise ConnectionError('upload worker failed')
    reply = json.loads(output, object_pairs_hook=strict_object)
    if 'error' in reply:
        # Preserve existing public exception categories without disclosing secrets.
        error = {'SSL': ssl.SSLError, 'RemoteDisconnected': http.client.RemoteDisconnected,
                 'TimeoutError': TimeoutError, 'ValueError': ValueError}.get(reply['error'], ConnectionError)
        raise error('upload request failed')
    t.fields(reply, ('code', 'ack', 'retry'))
    code, ack, retry = reply['code'], reply['ack'], reply['retry']
    if type(code) is not int or not 100 <= code <= 599 or type(retry) is not int or not 0 <= retry <= 300:
        raise ValueError('invalid worker response')
    if code in (200,202): t.ack(body,ack,code)
    elif ack is not None:
        if rejection_code(code,ack) is None:raise ValueError('unexpected worker rejection')
        if not diagnostics:ack=None
    return code, ack, retry


def _request_worker():
    try:
        # Envelope embeds the canonical batch, plus a small private credential/origin.
        raw = sys.stdin.buffer.read(t.MAX_BATCH + 16385)
        if len(raw) > t.MAX_BATCH + 16384: raise ValueError('worker input limit')
        value = json.loads(raw, object_pairs_hook=strict_object)
        t.fields(value, ('central','secret','body','cafile'))
        code, ack, retry = _upload_request(**value)
        result = {'code':code,'ack':ack,'retry':retry}
    except Exception as exc:
        if isinstance(exc, ssl.SSLError): kind = 'SSL'
        elif isinstance(exc, http.client.RemoteDisconnected): kind = 'RemoteDisconnected'
        elif isinstance(exc, TimeoutError): kind = 'TimeoutError'
        elif isinstance(exc, ValueError): kind = 'ValueError'
        else: kind = 'ConnectionError'
        result = {'error':kind}
    sys.stdout.buffer.write(t.canonical(result))


def retry_delay(attempt,retry_after=0):
    base=min(240,2**min(max(0,attempt),8))
    return min(300,max(retry_after,base+random.uniform(0,base/4)))


if __name__ == '__main__':
    if sys.argv[1:] != ['--request-worker']:
        raise SystemExit(2)
    _request_worker()
