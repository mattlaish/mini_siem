"""Explicit Phase 2 enrollment CLI; no background transport or queue mutation."""
import argparse
import getpass
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import sys
import urllib.parse
import warnings

from .queue import secure_dir
from . import __version__

FILE='enrollment.json'


def origin(value):
    try:
        p=urllib.parse.urlsplit(value)
        if p.scheme!='https' or not p.hostname or p.username or p.password or p.path not in ('','/') or p.query or p.fragment or not (p.port is None or 1<=p.port<=65535):
            raise ValueError()
        if any(ord(c)<33 or ord(c)>126 for c in value) or '\\' in value: raise ValueError()
        return 'https://'+p.netloc.lower()
    except ValueError:
        raise ValueError('invalid HTTPS origin') from None


def candidate(directory,central,create=False):
    secure_dir(directory,create=create)
    dfd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        try: fd=os.open(FILE,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=dfd)
        except FileNotFoundError:
            if not create: raise ValueError('candidate missing')
            state={'central':central,'secret':'pr_'+secrets.token_hex(32)}
            tmp='.enrollment-'+secrets.token_hex(16)
            fd=os.open(tmp,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600,dir_fd=dfd)
            try:
                with os.fdopen(fd,'wb') as f:
                    f.write(json.dumps(state).encode('ascii'));f.flush();os.fsync(f.fileno())
                # No-clobber publication; simultaneous enrollment cannot replace a secret.
                try: os.link(tmp,FILE,src_dir_fd=dfd,dst_dir_fd=dfd,follow_symlinks=False)
                except FileExistsError: pass
            finally:
                os.unlink(tmp,dir_fd=dfd);os.fsync(dfd)
            fd=os.open(FILE,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=dfd)
        with os.fdopen(fd,'rb') as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1 or st.st_size>4096:
                raise ValueError('unsafe candidate file')
            state=json.loads(f.read(4097))
        if not isinstance(state,dict) or set(state)!= {'central','secret'} or state['central']!=central or not isinstance(state['secret'],str) or not re.fullmatch('pr_[0-9a-f]{64}',state['secret']):
            raise ValueError('candidate origin or format mismatch')
        os.fsync(dfd)
        return state['secret']
    finally:
        os.close(dfd)


def request(central,path,secret,body=None,cafile=None):
    p=urllib.parse.urlsplit(central)
    context=ssl.create_default_context(cafile=cafile)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    conn=http.client.HTTPSConnection(p.hostname,p.port or 443,context=context,timeout=15)
    try:
        headers={'Authorization':'Bearer '+secret,'X-Protocol-Version':'1','Accept':'application/json'}
        if body is not None: headers['Content-Type']='application/json'
        conn.request('POST' if body is not None else 'GET','/api/v1/sensor-probes/'+path,
                     body=json.dumps(body).encode('ascii') if body is not None else None,headers=headers)
        response=conn.getresponse()
        data=response.read(8193)
        if len(data)>8192 or response.status not in (200,401,403,409,429,503,400,413,415):
            raise ValueError('unexpected response')
        if response.status!=200: return response.status,None
        obj=json.loads(data)
        if not isinstance(obj,dict) or obj.get('status') not in ('PENDING_APPROVAL','ACTIVE','DISABLED') or obj.get('protocol_version')!=1:
            raise ValueError('invalid status response')
        import uuid
        result={k:str(uuid.UUID(obj[k])) for k in ('probe_id','site_id')}
        result['status']=obj['status']
        return 200,result
    finally: conn.close()


def main(argv=None):
    os.umask(0o077)
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('command',choices=('enroll','status'))
    ap.add_argument('--central',required=True)
    ap.add_argument('--state-dir',required=True,type=Path)
    ap.add_argument('--ca-file',help='Explicit trusted CA bundle; certificate and hostname checks remain enabled')
    a=ap.parse_args(argv)
    try:
        central=origin(a.central)
        if not a.state_dir.is_absolute(): raise ValueError('absolute state directory required')
        secret=candidate(a.state_dir,central,create=a.command=='enroll')
        code,result=request(central,'enroll/status',secret,cafile=a.ca_file)
        if code==401 and a.command=='enroll':
            if not sys.stdin.isatty(): raise ValueError('interactive terminal required')
            with warnings.catch_warnings():
                warnings.simplefilter('error',getpass.GetPassWarning)
                token=getpass.getpass('One-time enrollment token: ')
            if not re.fullmatch('en_[0-9a-f]{64}',token): raise ValueError('invalid token')
            code,result=request(central,'enroll',token,{'protocol_version':1,'candidate_verifier':hashlib.sha256(secret.encode('ascii')).hexdigest(),'probe_version':__version__},a.ca_file)
        if code!=200:
            print('Enrollment not confirmed; HTTP '+str(code)+'. Candidate retained; retry status or contact administrator.',file=sys.stderr);return 1
        print(json.dumps(result,sort_keys=True));return 0
    except (OSError,ValueError,TypeError,KeyError, http.client.HTTPException,getpass.GetPassWarning) as e:
        print('Enrollment operation failed ('+type(e).__name__+'); candidate retained if created.',file=sys.stderr);return 1


if __name__=='__main__': raise SystemExit(main())
