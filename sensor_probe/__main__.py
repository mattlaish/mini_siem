"""CLI: explicit initialization, local collection and metadata-only status."""
import argparse
import fcntl
import json
import os
import sqlite3
import sys

from .config import Config
from .queue import DB_NAME, connect, init_queue, secure_dir, APPLICATION_ID, BOUND_SCHEMAS, QUEUE_SCHEMAS, quarantine_totals, writer_lock, Queue, verify, Refused
from .collector import run


def status(cfg):
    secure_dir(cfg.queue_dir)
    fd=os.open(cfg.queue_dir/'writer.lock',os.O_RDONLY|os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
            running=False
        except BlockingIOError:
            running=True
        conn=connect(cfg.queue_dir/DB_NAME,'ro')
        try:
            conn.execute('BEGIN')
            if conn.execute('PRAGMA application_id').fetchone()[0]!=APPLICATION_ID or conn.execute('PRAGMA user_version').fetchone()[0] not in QUEUE_SCHEMAS:
                raise ValueError('unknown queue database schema')
            row=conn.execute('SELECT installation_id,accepted,raw_bytes FROM state WHERE singleton=1').fetchone()
            if row is None:
                raise ValueError('missing queue state')
            from .queue import capture_fenced
            result={'writer_lock_held':running,'queue':dict(row),'central_transport':'QUALIFICATION_BLOCKED','capture_fenced':capture_fenced(cfg.queue_dir)}
            if conn.execute('PRAGMA user_version').fetchone()[0]in BOUND_SCHEMAS:
                retired=conn.execute('SELECT retired,last_ack_at FROM transport_state WHERE id=1').fetchone()
                if retired is None:raise ValueError('missing transport state')
                result['queue'].update(highwater=row['accepted'],accepted=row['accepted']-retired['retired'],last_ack_at=retired['last_ack_at'])
            quarantined,quarantined_bytes=quarantine_totals(conn)
            result['queue'].update(quarantined_events=quarantined,quarantined_raw_bytes=quarantined_bytes)
            if not 0<=quarantined<=(retired['retired'] if 'highwater' in result['queue'] else 0):raise ValueError('quarantine accounting mismatch')
            if 'highwater' in result['queue']:
                result['queue']['central_acknowledged_events']=retired['retired']-quarantined
            try:
                with open(cfg.queue_dir/'health.json','rb') as f:
                    snapshot=json.loads(f.read(65536))
                if snapshot['queue']['installation_id']==row['installation_id']:
                    result['last_snapshot']=snapshot
                    result['snapshot_authority']='LAST_OBSERVATION_NOT_LIVENESS_PROOF'
            except (OSError,ValueError,KeyError,TypeError):
                pass
            return result
        finally:
            conn.close()
    finally:
        os.close(fd)


def quarantine_command(cfg,args):
    from . import transport as tr
    from types import SimpleNamespace
    if os.geteuid()==0:raise ValueError('quarantine requires non-root queue owner')
    secure_dir(cfg.queue_dir)
    expected={'quarantine-preview':(), 'quarantine-list':(), 'quarantine-apply':('approve','reason'),
              'quarantine-export':('batch_id','output')}[args.command]
    if {key for key in ('approve','reason','batch_id','output') if getattr(args,key) is not None}!=set(expected):
        raise ValueError('invalid quarantine command arguments')
    with writer_lock(cfg.queue_dir):
        if args.command=='quarantine-apply':
            # Verify exact durable state before mutation; no network or control-plane access.
            q=Queue(cfg)
            try:return tr.quarantine_apply(q,args.approve,args.reason)
            finally:q.close()
        conn=connect(cfg.queue_dir/DB_NAME,'ro')
        try:
            conn.execute('BEGIN');verify(conn);q=SimpleNamespace(conn=conn)
            if args.command=='quarantine-preview':return tr.quarantine_preview(q)
            if args.command=='quarantine-list':return tr.quarantine_list(q)
            from pathlib import Path
            output=Path(args.output)
            if output.resolve().is_relative_to(cfg.queue_dir):raise ValueError('export outside queue directory required')
            return tr.quarantine_export(q,args.batch_id,output)
        finally:conn.close()


def main(argv=None):
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command',choices=('validate','init','run','status','quarantine-preview','quarantine-apply','quarantine-list','quarantine-export'))
    parser.add_argument('--config',required=True)
    parser.add_argument('--approve')
    parser.add_argument('--reason')
    parser.add_argument('--batch-id')
    parser.add_argument('--output')
    args=parser.parse_args(argv)
    try:
        cfg=Config.load(args.config)
        if args.command.startswith('quarantine-'):
            print(json.dumps(quarantine_command(cfg,args),sort_keys=True));return 0
        if any(getattr(args,key) is not None for key in ('approve','reason','batch_id','output')):raise ValueError('unexpected quarantine argument')
        if args.command=='validate': print('CONFIG_VALID')
        elif args.command=='init': init_queue(cfg); print('QUEUE_INITIALIZED')
        elif args.command=='run': run(cfg)
        else: print(json.dumps(status(cfg),sort_keys=True))
        return 0
    except (OSError,ValueError,sqlite3.Error,Refused,KeyError,TypeError) as e:
        # Do not include raw logs, configuration values or arbitrary exception text.
        print('sensor_probe: operation failed ('+type(e).__name__+')',file=sys.stderr)
        return 1


if __name__=='__main__':
    raise SystemExit(main())
