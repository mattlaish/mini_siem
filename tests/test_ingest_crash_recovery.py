"""Process-kill recovery, not a power-loss/disk-controller durability test."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import pytest
import db
from event_work import store_batch
from ingest_journal import Journal
from listener import Storage

CHILD = '''
import json,os,signal,sys
from event_work import store_batch
from ingest_journal import Journal
from listener import Storage
cfg=json.load(sys.stdin)
rows=Journal(cfg).next_batch(0,1)
assert len(rows)==3
s=Storage(db_config=cfg)
def kill(*args):
    if os.name == 'nt':
        os._exit(29)
    os.kill(os.getpid(),signal.SIGKILL)
store_batch(s,rows,lambda e:{'user':'Straße','message':e['message']},diagnostic=kill if sys.argv[1]=='before' else None)
kill()
'''

def run_crash_case(cfg, when):
    j=Journal(cfg)
    receipts=[j.submit(f'crash evidence {i}', '192.0.2.1') for i in range(3)]
    assert all(receipts)
    env={k:v for k,v in os.environ.items() if not k.startswith(('MINISIEM_','PG'))}
    env['PYTHONDONTWRITEBYTECODE']='1'
    result=subprocess.run([sys.executable,'-B','-c',CHILD,when],input=json.dumps(cfg),text=True,capture_output=True,
                          cwd=Path(__file__).resolve().parents[1],env=env,timeout=30)
    expected_code = 29 if os.name == "nt" else -signal.SIGKILL
    assert result.returncode == expected_code, result.stderr
    j=Journal(cfg)
    assert j.stats()['queued']==3
    c=db.connect(cfg)
    try:
        # PG backend may still be completing its disconnect rollback.
        if c.backend=='postgres':
            c.execute("SET LOCAL lock_timeout='10s'")
            c.execute_raw('LOCK TABLE event_work IN SHARE ROW EXCLUSIVE MODE')
        expected=0 if when=='before' else 3
        for table in ('logs','event_work','ingest_receipts'):
            assert c.execute(f'SELECT count(*) AS n FROM {table}').fetchone()['n']==expected
    finally:c.close()
    s=Storage(db_config=cfg)
    try:
        rows=j.next_batch(0,1)
        assert [r['receipt_id'] for r in rows]==receipts
        for _ in range(2):store_batch(s,rows,lambda e:{'user':'Straße','message':e['message']})
        j.acknowledge(rows)
        j.acknowledge(rows)
        assert j.stats()['queued']==0 and j.stats()['stored']==3
        c=s.conn
        assert c.execute('SELECT count(*) AS n FROM logs').fetchone()['n']==3
        assert c.execute('SELECT count(*) AS n FROM log_fields').fetchone()['n']==6
        assert c.execute('SELECT count(DISTINCT log_id) AS n FROM ingest_receipts').fetchone()['n']==3
        assert [r['message'] for r in c.execute('SELECT message FROM logs ORDER BY id')]==[f'crash evidence {i}' for i in range(3)]
    finally:s.close()

@pytest.mark.parametrize('when',['before','after'])
def test_sqlite_abrupt_process_recovery(tmp_path,when):
    cfg=db.config_from_path(str(tmp_path/'crash.db'))
    cfg['ingest']={'spool_directory':str(tmp_path/'spool')}
    db.initialize(cfg)
    run_crash_case(cfg,when)


def test_ack_identity_failure_rolls_back_the_batch(tmp_path):
    cfg = db.config_from_path(str(tmp_path / "events.db"))
    cfg["ingest"] = {"spool_directory": str(tmp_path / "spool")}
    journal = Journal(cfg)
    for message in ("first event", "second event"):
        assert journal.submit(message, "192.0.2.1")
    batch = journal.next_batch(0, 1)
    mismatched = [batch[0], {**batch[1], "size": batch[1]["size"] + 1}]
    with pytest.raises(ValueError, match="ACK identity mismatch"):
        journal.acknowledge(mismatched)
    assert journal.stats()["queued"] == 2
    assert journal.stats()["stored"] == 0
    journal.acknowledge(batch)
    journal.acknowledge(batch)
    assert journal.stats()["queued"] == 0
    assert journal.stats()["stored"] == 2
