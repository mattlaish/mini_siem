"""Integrated outbound control loop; transport requires Central qualification admission."""
import argparse
import datetime as dt
import fcntl
import http.client
import hashlib
import sys
import json
import os
from pathlib import Path
import queue
import random
import re
import secrets
import ssl
import stat
import threading
import time
import urllib.parse
import uuid
from dataclasses import replace

from . import __version__, control_contract as c, transport_contract as tc
from .config import Config, Listener, strict_object
from . import telemetry as tm
from .enrollment import candidate, origin
from .queue import secure_dir
from .collector import run


def read_private(directory,name):
    fd=os.open(directory/name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1 or st.st_size>65536:
            raise ValueError('unsafe state file')
        return json.loads(f.read(65537),object_pairs_hook=strict_object)


def persist(directory,name,obj):
    # Trusted private service directory. A failed fsync is an uncertain write;
    # callers must not advance in-memory state or overwrite with stale content.
    dfd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    tmp='.control-'+secrets.token_hex(16)
    try:
        try: read_private(directory,name)
        except FileNotFoundError:pass
        fd=os.open(tmp,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600,dir_fd=dfd)
        with os.fdopen(fd,'wb') as f:
            f.write(c.canonical(obj).encode('ascii'));f.flush();os.fsync(f.fileno())
        os.replace(tmp,name,src_dir_fd=dfd,dst_dir_fd=dfd);os.fsync(dfd)
    finally:
        try:os.unlink(tmp,dir_fd=dfd)
        except FileNotFoundError:pass
        os.close(dfd)


def apply_policy(local,obj):
    c.configuration(obj)
    listeners=tuple(Listener(**item) for item in obj['listeners'])
    if not set(listeners)<=set(local.listeners) or obj['max_events']>local.max_events or not local.max_frame_bytes<=obj['max_queue_bytes']<=local.max_queue_bytes:
        raise ValueError('local ceiling violated')
    return replace(local,listeners=listeners,max_events=obj['max_events'],max_queue_bytes=obj['max_queue_bytes'])


def identity(obj):
    return tuple(str(uuid.UUID(obj[k])) for k in ('probe_id','site_id'))


def response_version(obj):
    if not isinstance(obj,dict) or type(obj.get('protocol_version')) is not int or obj['protocol_version']!=1:raise ValueError('unsupported protocol')


def request(central,path,secret,body=None,cafile=None,extra=None):
    p=urllib.parse.urlsplit(origin(central));ctx=ssl.create_default_context(cafile=cafile);ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    conn=http.client.HTTPSConnection(p.hostname,p.port or 443,context=ctx,timeout=10)
    try:
        headers={'Authorization':'Bearer '+secret,'X-Protocol-Version':'1','Accept':'application/json',**(extra or {})}
        if body is not None:headers['Content-Type']='application/json'
        conn.request('POST' if body is not None else 'GET','/api/v1/sensor-probes/'+path,body=c.canonical(body).encode('ascii') if body is not None else None,headers=headers)
        r=conn.getresponse();raw=r.read(8193)
        if len(raw)>8192 or r.status not in (200,304,400,401,403,409,413,415,429,503):raise ValueError('unexpected response')
        if r.status!=200:
            retry=r.getheader('Retry-After','')
            error=None
            if r.status==409:
                try:
                    obj=json.loads(raw,object_pairs_hook=strict_object)
                    if obj=={'error':'ROTATION_CANDIDATE_RETIRED'}:error=obj
                except (ValueError,TypeError):pass
            return r.status,error,min(300,int(retry)) if retry.isdigit() and len(retry)<=5 else 0
        obj=json.loads(raw,object_pairs_hook=strict_object);response_version(obj)
        return 200,obj,0
    finally:conn.close()


# Reserve headroom under the existing per-peer 120 request/minute limit for
# a single Probe's heartbeat/config/rotation. Shared NAT peers still share
# the Central limiter; honor its Retry-After rather than relaxing it.
UPLOAD_MIN_INTERVAL = 0.6
UPLOAD_IDLE_INTERVAL = 2.0


class ControlLoop:
    def __init__(self,local,directory,central,cafile=None):
        self.local=local;self.dir=directory;self.central=origin(central);self.cafile=cafile
        secure_dir(directory)
        if directory==local.queue_dir or directory in local.queue_dir.parents or local.queue_dir in directory.parents:raise ValueError('separate state directory required')
        self.secret=candidate(directory,self.central);self.halt=threading.Event();self.pending=queue.Queue(1);self.snapshot=None;self.error=None;self.started=time.monotonic();self.last_poll=0
        self.telemetry_version=0;self.rate_sampler=tm.RateSampler()
        self.transport_jobs=queue.Queue(1);self.transport_max_events=tc.LEGACY_MAX_EVENTS;self._transfer_progress=False;self.transport_ready=False;self.transport_status='QUALIFICATION_BLOCKED';self.transport_diagnostic=None;self.status='NOT_CONNECTED';self.cfg=local;self.lkg=None;self.thread=None
        try:self.state=read_private(directory,'control-state.json')
        except FileNotFoundError:self.state={'central':self.central,'identity':None,'sequence':0,'replacement':None}
        c.fields(self.state,('central','identity','sequence','replacement'))
        if self.state['central']!=self.central:raise ValueError('state origin mismatch')
        c.number(self.state['sequence']);ident=self.state['identity'];r=self.state['replacement']
        if ident is not None and (not isinstance(ident,list) or len(ident)!=2 or any(str(uuid.UUID(x))!=x for x in ident)):raise ValueError('invalid identity')
        if r is not None and (not isinstance(r,str) or not re.fullmatch('pr_[0-9a-f]{64}',r)):raise ValueError('invalid replacement')
        try:self.lkg=read_private(directory,'control-lkg.json')
        except FileNotFoundError:pass
        if self.lkg:
            self.cfg=self.validate_config(self.lkg,initial=True)

    def save(self,**updates):
        state={**self.state,**updates};persist(self.dir,'control-state.json',state);self.state=state

    def bind_identity(self,obj):
        ident=list(identity(obj))
        if self.state['identity'] is None:self.save(identity=ident)
        elif ident!=self.state['identity']:raise ValueError('identity mismatch')

    def validate_config(self,obj,initial=False):
        c.fields(obj,('protocol_version','schema_version','revision','config_sha256','config','probe_id','site_id'))
        response_version(obj)
        if type(obj['schema_version']) is not int or obj['schema_version']!=1 or list(identity(obj))!=self.state['identity']:raise ValueError('configuration identity/schema mismatch')
        c.number(obj['revision'],1)
        if not initial and self.lkg and obj['revision']<=self.lkg['revision']:raise ValueError('stale revision')
        if c.config_hash(obj['config'])!=obj['config_sha256']:raise ValueError('configuration hash mismatch')
        return apply_policy(self.local,obj['config'])

    def start(self,collector):
        self.tick(collector)
        self.thread=threading.Thread(target=self.loop,daemon=True,name='probe-control');self.thread.start()

    def tick(self,collector):
        try:obj,done,result=self.pending.get_nowait()
        except queue.Empty:pass
        else:
            try:cfg=self.validate_config(obj)
            except (ValueError,TypeError,KeyError):self.error='CONFIG_REJECTED'
            else:
                try:self.error=collector.apply_config(cfg,lambda:persist(self.dir,'control-lkg.json',obj))
                except BaseException:
                    self.error='CONFIG_PERSIST_FAILED';result.append(self.error);done.set();raise
                if self.error is None:self.lkg=obj
            result.append(self.error);done.set()
        # Only the existing collector thread owns the SQLite writer. The network
        # thread exchanges immutable batch data and exact ACKs through one job.
        try: op,args,done,result=self.transport_jobs.get_nowait()
        except queue.Empty: pass
        else:
            from . import transport as tr
            try:
                if op=='prepare':
                    probe,site,limit=args
                    tr.bind(collector.queue,self.central,site,probe)
                    result.append(tr.prepare(collector.queue,limit))
                elif op=='record_rejection':
                    from .queue import Refused
                    try:result.append(tr.record_rejection(collector.queue,*args))
                    except Refused:result.append(False)  # no evidence space; exact batch remains blocked
                elif op=='retire':
                    tr.retire(collector.queue,*args)
                    collector.counts['acknowledged']+=len(args[0]['events']);result.append(True)
                else:raise ValueError('unknown transport job')
            except BaseException:
                self.transport_status='LOCAL_TRANSPORT_BLOCKED';result.append(None);done.set()
                # Never continue on uncertain local commit or identity mismatch.
                raise
            done.set()
        now=time.monotonic()
        if now-self.last_poll>=1 or self.snapshot is None:
            q=collector.queue.status();old=q['oldest_received_at'];age=max(0,int((dt.datetime.now(dt.timezone.utc)-dt.datetime.fromisoformat(old)).total_seconds())) if old else 0
            err=self.error or ('COLLECTOR_DEGRADED' if collector.last_error_code or q.get('quarantined_events',0) or q['events']>=collector.cfg.max_events or q['raw_bytes']>=collector.cfg.max_queue_bytes else None)
            counts=collector.counts
            rates=self.rate_sampler.observe(int(now*1000),(counts['udp_received'],counts['tcp_received'],counts['accepted'],counts['acknowledged']))
            diagnostic=self.transport_diagnostic
            telemetry={'version':tm.VERSION,'rates':rates,'collection':{k:counts[k] for k in tm.EXTRA_COUNTERS},
                       'disk_bytes':q['disk_bytes'],'free_bytes':q['free_bytes'],
                       'limits':{'max_events':collector.cfg.max_events,'max_raw_bytes':collector.cfg.max_queue_bytes,
                                 'max_disk_bytes':collector.cfg.max_disk_bytes,'min_free_bytes':collector.cfg.min_free_bytes},
                       'kernel_drop_coverage':collector.kernel_drop_coverage(),
                       'rejection_state':diagnostic['state'] if diagnostic else None,
                       'rejection_http_status':diagnostic.get('http_status') if diagnostic else None,
                       'rejection_code':diagnostic.get('error_code') if diagnostic else None}
            self.snapshot={'protocol_version':1,'probe_version':__version__,'uptime_seconds':int(now-self.started),'applied_config_revision':self.lkg['revision'] if self.lkg else 0,'applied_config_sha256':self.lkg['config_sha256'] if self.lkg else None,'queue':{'events':q['events'],'bytes':q['raw_bytes'],'oldest_age_seconds':age,'last_ack_at':q['last_ack_at']},'collection':{k:collector.counts[k] for k in c.COUNTERS},'health':{'state':'DEGRADED' if err else 'HEALTHY','last_error_code':err},'telemetry':telemetry}
            self.last_poll=now

    def rpc(self,path,secret=None,body=None,extra=None):
        try:return request(self.central,path,secret or self.secret,body,self.cafile,extra)
        except OSError as exc:raise ConnectionError('network operation failed') from exc

    def rotate(self,authorized):
        # The saved replacement is tried first after an ambiguous response.
        new=self.state['replacement']
        if new is None:
            if not authorized:return 0
            new='pr_'+secrets.token_hex(32);self.save(replacement=new)
        code,obj,retry=self.rpc('rotation/confirm',new,{'protocol_version':1})
        if code==429:return max(1,retry)
        if code==401 and authorized:
            code,obj,retry=self.rpc('rotation/register',body={'protocol_version':1,'candidate_verifier':hashlib.sha256(new.encode('ascii')).hexdigest()})
            if code==429:return max(1,retry)
            if code==409 and obj=={'error':'ROTATION_CANDIDATE_RETIRED'}:
                # Authenticated old credential and explicit same-probe retirement
                # receipt: safe to generate a fresh replacement, never resurrect.
                self.save(replacement='pr_'+secrets.token_hex(32));return 0
            if code!=200 or obj.get('status')!='REPLACEMENT_REGISTERED':return 0
            code,obj,retry=self.rpc('rotation/confirm',new,{'protocol_version':1})
            if code==429:return max(1,retry)
        if code==200 and obj.get('status')=='ROTATION_CONFIRMED':
            self.bind_identity(obj)
            persist(self.dir,'enrollment.json',{'central':self.central,'secret':new});self.secret=new;self.save(replacement=None)
        # Retain ambiguous candidate until confirmation or explicit retirement.
        return 0

    def once(self):
        self.transport_ready=False;self.transport_status='QUALIFICATION_BLOCKED'
        if self.state['replacement'] is not None:
            retry=self.rotate(False)
            if retry:return False,retry
        self.save(sequence=self.state['sequence']+1)
        snapshot={**self.snapshot,'sequence':self.state['sequence']}
        # An authenticated legacy heartbeat negotiates the optional extension.
        # On failed/ambiguous requests, the next heartbeat returns to legacy.
        negotiated=self.telemetry_version;self.telemetry_version=0
        snapshot_age=time.monotonic()-self.started-snapshot.get('uptime_seconds',0)
        if negotiated!=tm.VERSION or not 0<=snapshot_age<=5:
            snapshot.pop('telemetry',None)
        code,obj,retry=self.rpc('heartbeat',body=snapshot)
        if code!=200:self.status='AUTHORIZATION_BLOCKED' if code in (401,403) else 'CONTROL_UNAVAILABLE';return False,retry
        self.bind_identity(obj)
        if obj.get('supported_protocol_versions')!=[1] or obj.get('status') not in ('ACTIVE','DISABLED') or obj.get('heartbeat_interval_seconds')!=c.INTERVAL or type(obj.get('rotation_authorized')) is not bool:raise ValueError('invalid heartbeat response')
        capability=obj.get('telemetry_version')
        self.telemetry_version=tm.VERSION if type(capability) is int and capability==tm.VERSION else 0
        self.status=obj['status'];desired=c.number(obj['desired_config_revision'])
        if self.status!='ACTIVE':return True,0
        if desired<snapshot['applied_config_revision']:raise ValueError('central revision regression')
        if desired!=snapshot['applied_config_revision']:
            code,cfg,retry=self.rpc('config',extra={'X-Applied-Revision':str(snapshot['applied_config_revision']),'X-Applied-Hash':snapshot['applied_config_sha256'] or ''})
            if code!=200:
                self.status='AUTHORIZATION_BLOCKED' if code in (401,403) else 'CONTROL_UNAVAILABLE';return False,retry
            if cfg.get('revision')!=desired:raise ValueError('desired revision changed')
            done=threading.Event();result=[];self.pending.put_nowait((cfg,done,result))
            while not self.halt.is_set() and not done.wait(.2):pass
            if not done.is_set():return False,0
        retry=self.rotate(obj['rotation_authorized'])
        if type(obj.get('transport_ready',False)) is not bool:raise ValueError('invalid transport capability')
        limit=obj.get('transport_max_events',tc.LEGACY_MAX_EVENTS)
        if type(limit) is not int or not 1<=limit<=tc.MAX_EVENTS:raise ValueError('invalid transport batch capability')
        self.transport_max_events=limit
        self.transport_ready=bool(not retry and obj.get('transport_ready',False) and self.state['replacement'] is None)
        self.transport_status='READY' if self.transport_ready else 'QUALIFICATION_BLOCKED'
        return not bool(retry),retry

    def transport_job(self,op,args):
        done=threading.Event();result=[];self.transport_jobs.put_nowait((op,args,done,result))
        while not self.halt.is_set() and not done.wait(.2):pass
        return result[0] if done.is_set() and result else None

    def transfer_once(self):
        from . import transport as tr
        self._transfer_progress=False
        if not self.transport_ready or self.status!='ACTIVE' or not self.state['identity']:
            return True,0
        body=self.transport_job('prepare',(*self.state['identity'],self.transport_max_events))
        if body is None:return True,0
        if len(body['events'])>self.transport_max_events:
            self.transport_status='BATCH_CAPABILITY_MISMATCH'
            self.transport_diagnostic={'state':'CAPABILITY_MISMATCH','batch_id':body['batch_id'],'event_count':len(body['events']),'max_events':self.transport_max_events}
            return False,0
        code,ack,retry=tr.upload(self.central,self.secret,body,self.cafile,diagnostics=True)
        if code not in (200,202):
            self.transport_diagnostic=tr.rejection_diagnostic(body,code,ack,retry)
            self.transport_status=self.transport_diagnostic['state']
            if (code==400 and tr.rejection_code(code,ack)==tr.QUARANTINE_CODE
                    and self.transport_diagnostic['unrepresentable_raw_count']):
                self.transport_job('record_rejection',(body,code,ack))
            if code in (401,403):self.transport_ready=False
            return False,retry
        if self.transport_job('retire',(body,code,ack)) is not True:return False,0
        self.transport_diagnostic=None;self.transport_status='ACKNOWLEDGED';self._transfer_progress=True
        return True,0

    def loop(self):
        from .transport import retry_delay
        delay=1;heartbeat_due=0;upload_due=0;attempt=0
        while not self.halt.is_set():
            now=time.monotonic()
            if now>=heartbeat_due:
                try:ok,retry=self.once()
                except (ValueError,TypeError,KeyError,http.client.HTTPException,ssl.SSLError,ConnectionError,TimeoutError):
                    self.transport_ready=False;self.status='CONTROL_UNAVAILABLE';ok,retry=False,0
                except OSError:
                    self.status='CONTROL_IO_BLOCKED';break
                delay=1 if ok else min(300,delay*2)
                heartbeat_due=time.monotonic()+(c.INTERVAL if ok else max(retry,delay+random.uniform(0,delay/4)))
            elif self.transport_ready and now>=upload_due:
                upload_started=time.monotonic()
                try:ok,retry=self.transfer_once()
                except (ValueError,TypeError,KeyError,http.client.HTTPException,OSError):
                    self.transport_status='UPLOAD_UNAVAILABLE';ok,retry=False,0
                attempt=0 if ok else min(8,attempt+1)
                finished=time.monotonic()
                if ok and self._transfer_progress:
                    upload_due=max(finished,upload_started+UPLOAD_MIN_INTERVAL)
                else:
                    upload_due=finished+(UPLOAD_IDLE_INTERVAL if ok else retry_delay(attempt,retry))
            next_due=min(heartbeat_due,upload_due) if self.transport_ready else heartbeat_due
            self.halt.wait(max(0,min(1,next_due-time.monotonic())))

    def stop(self):
        self.halt.set()
        if self.thread:self.thread.join(timeout=12)


def main(argv=None):
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--config',required=True);p.add_argument('--state-dir',required=True,type=Path);p.add_argument('--central',required=True);p.add_argument('--ca-file')
    a=p.parse_args(argv)
    try:
        secure_dir(a.state_dir)
        fd=os.open(a.state_dir/'control.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
        try:
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)!=0o600:raise ValueError('unsafe lock')
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            ctl=ControlLoop(Config.load(a.config),a.state_dir,a.central,a.ca_file);run(ctl.cfg,ctl)
        finally:os.close(fd)
        return 0
    except (OSError,ValueError,TypeError,KeyError):
        print('sensor_probe: control runtime failed',file=sys.stderr);return 1


if __name__=='__main__':raise SystemExit(main())
